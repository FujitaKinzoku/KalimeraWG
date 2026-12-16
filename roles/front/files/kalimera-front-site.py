#!/usr/bin/env python3
"""Сайт в корне FRONT: сайт вымышленной платформы хранения и обмена медиафайлами.

Nginx на FRONT отвечает не только на путь XHTTP: всё остальное получает этот
сайт. Без него домен с настоящим сертификатом на любой запрос отдавал 404 и
выглядел заглушкой. Сборщик собирает сайт вымышленного сервиса для фото, видео,
аудио и документов уровня коммерческого продукта: главная страница с окном
продукта и возможностями, рабочая панель (обзор, медиатека с разделами «Фото»,
«Видео», «Аудио», «Документы», коллекции, общий доступ, страница каждого файла),
справка с поиском, «о сервисе», контакты, вход, политика конфиденциальности,
условия использования и своя страница 404.

Файлы медиатеки настоящие и собираются здесь же, только стандартной
библиотекой: снимки - слоистые пейзажи в SVG, ролики - H.264 в MP4 (собственный
минимальный кодировщик), звуки - FLAC, документы - PDF и текст. Всё, что о файле
написано на странице, совпадает с тем, что скачивается.

Сервис ВЫМЫШЛЕННЫЙ. Название, палитра, набор файлов, адреса страниц и контакты
выводятся из случайного зерна установки (название можно задать явно), поэтому у
каждой установки сайт свой, а после замены FRONT остаётся прежним. Формы и
«загрузка» НИЧЕГО не передают и не сохраняют: у полей нет атрибута name, у форм
нет action и метода, сценарий не делает сетевых запросов и не пишет в
хранилище браузера; выбранные пользователем файлы только показываются в той же
вкладке и забываются при уходе со страницы. Сайт закрыт от индексации.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import html
import json
import math
import operator
import os
import re
import shutil
import struct
import sys
import zlib
from bisect import bisect_right
from dataclasses import dataclass, field
from itertools import accumulate, repeat
from pathlib import Path
from string import Template

# Меняется только намеренно: от неё зависит, пересобирается ли сайт при
# обновлении каскада. Правка генератора без смены номера оставляет уже
# собранный сайт как есть, и его страницы не получают новые даты и ETag.
GENERATOR_REVISION = 4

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



# --- демонстрационные файлы -------------------------------------------------
#
# Медиатека сайта показывает настоящие файлы: всё, что о файле написано на
# странице (формат, размер, длительность, разрешение, число страниц), совпадает
# с тем, что скачивается. Видео, звук, документы и картинка для соцсетей
# собираются здесь же, только стандартной библиотекой. Вывод не зависит от
# платформы: вместо math.sin и math.exp - свои функции на сложении, умножении и
# round() (их результат одинаков везде), остальное округляется до целых перед
# записью.

# Слова, которых не должно быть ни в одном файле сайта, включая байты роликов,
# звуков и картинок: в точках и отсчётах такое сочетание изредка складывается
# случайно, и тогда файл собирается заново (другой попыткой или сжатием).
SUSPICIOUS = re.compile(rb"kalimera|vless|xray|xhttp|vpn|proxy|wireguard|amnezia|tunnel", re.IGNORECASE)

TAU = 6.283185307179586
PI = 3.141592653589793
HALF_PI = 1.5707963267948966


def dsin(x: float) -> float:
    """Синус без math.sin: ряд Тейлора после приведения к [-pi/2, pi/2]."""
    x -= round(x / TAU) * TAU
    if x > HALF_PI:
        x = PI - x
    elif x < -HALF_PI:
        x = -PI - x
    s = x * x
    return x * (1 + s * (-1 / 6 + s * (1 / 120 + s * (-1 / 5040 + s * (1 / 362880 + s * (
        -1 / 39916800 + s * (1 / 6227020800 + s * (-1 / 1307674368000))))))))


def dcos(x: float) -> float:
    return dsin(x + HALF_PI)


def dexp(x: float) -> float:
    """Экспонента без math.exp: ряд для малого аргумента и возведение в квадрат."""
    halvings = 0
    while x > 0.5 or x < -0.5:
        x /= 2
        halvings += 1
    term = total = 1.0
    for index in range(1, 16):
        term *= x / index
        total += term
    for _ in range(halvings):
        total *= total
    return total


def clamp(value, low, high):
    return low if value < low else high if value > high else value


def yuv(color: str) -> tuple[int, int, int]:
    """Цвет в Y'CbCr по BT.709, ограниченный диапазон (так кодируется видео)."""
    red, green, blue = (part / 255 for part in rgb(color))
    luma = 0.2126 * red + 0.7152 * green + 0.0722 * blue
    return (
        clamp(round(16 + 219 * luma), 16, 235),
        clamp(round(128 + 224 * (blue - luma) / 1.8556), 16, 240),
        clamp(round(128 + 224 * (red - luma) / 1.5748), 16, 240),
    )


def stop_color(stops: list[tuple[float, str]], y: float) -> str:
    """Цвет градиента в точке y по опорным точкам [(y, цвет)]."""
    if y <= stops[0][0]:
        return stops[0][1]
    for (y0, c0), (y1, c1) in zip(stops, stops[1:]):
        if y <= y1:
            return mix(c0, c1, (y - y0) / (y1 - y0)) if y1 > y0 else c1
    return stops[-1][1]


def ellipse_points(cx: float, cy: float, rx: float, ry: float, count: int = 40,
                   start: float = 0.0, end: float = TAU) -> list[tuple[float, float]]:
    return [
        (cx + rx * dcos(start + (end - start) * index / count), cy + ry * dsin(start + (end - start) * index / count))
        for index in range(count + (0 if end - start >= TAU else 1))
    ]


def rounded_rect(x: float, y: float, width: float, height: float, radius: float) -> list[tuple[float, float]]:
    radius = min(radius, width / 2, height / 2)
    points: list[tuple[float, float]] = []
    corners = ((x + width - radius, y + radius, -HALF_PI), (x + width - radius, y + height - radius, 0.0),
               (x + radius, y + height - radius, HALF_PI), (x + radius, y + radius, PI))
    for cx, cy, angle in corners:
        points += ellipse_points(cx, cy, radius, radius, 6, angle, angle + HALF_PI)
    return points


class Canvas:
    """Растровый холст из трёх плоскостей.

    Режим "yuv" - яркость и две цветоразностные плоскости вдвое меньше (4:2:0,
    как в видео), режим "rgb" - три полноразмерных канала (для PNG). Фигуры
    сглаживаются: доля покрытия точки смешивает цвет фигуры с тем, что под ней.
    """

    SUB = 4

    def __init__(self, width: int, height: int, mode: str = "yuv") -> None:
        self.width, self.height, self.mode = width, height, mode
        if mode == "yuv":
            self.sizes = ((width, height, 1), (width // 2, height // 2, 2), (width // 2, height // 2, 2))
        else:
            self.sizes = ((width, height, 1),) * 3
        self.planes = [bytearray(w * h) for w, h, _ in self.sizes]

    def copy(self) -> "Canvas":
        other = Canvas.__new__(Canvas)
        other.width, other.height, other.mode, other.sizes = self.width, self.height, self.mode, self.sizes
        other.planes = [bytearray(plane) for plane in self.planes]
        return other

    def values(self, color: str) -> tuple[int, int, int]:
        return yuv(color) if self.mode == "yuv" else rgb(color)

    @staticmethod
    def _blend(plane: bytearray, offset: int, value: int, alpha: float) -> None:
        old = plane[offset]
        plane[offset] = round(old + (value - old) * alpha)

    def gradient(self, top: int, bottom: int, stops: list[tuple[float, str]]) -> None:
        """Строки от top до bottom: каждая одного цвета по всей ширине."""
        for index, (pw, ph, scale) in enumerate(self.sizes):
            plane = self.planes[index]
            for row in range(top // scale, min(ph, -(-bottom // scale))):
                value = self.values(stop_color(stops, (row + 0.5) * scale))[index]
                plane[row * pw:(row + 1) * pw] = bytes((value,)) * pw

    def rect(self, x0: int, y0: int, x1: int, y1: int, color: str) -> None:
        """Непрозрачный прямоугольник по целым координатам (чётным для 4:2:0)."""
        values = self.values(color)
        for index, (pw, ph, scale) in enumerate(self.sizes):
            plane = self.planes[index]
            left, right = clamp(x0 // scale, 0, pw), clamp(-(-x1 // scale), 0, pw)
            if right <= left:
                continue
            run = bytes((values[index],)) * (right - left)
            for row in range(clamp(y0 // scale, 0, ph), clamp(-(-y1 // scale), 0, ph)):
                plane[row * pw + left:row * pw + right] = run

    def ridge(self, points: list[tuple[float, float]], color: str, bottom: float | None = None) -> None:
        """Фигура под ломаной points (x по возрастанию) до bottom или низа холста."""
        values = self.values(color)
        xs = [point[0] for point in points]

        def height(x: float) -> float:
            if x <= xs[0]:
                return points[0][1]
            if x >= xs[-1]:
                return points[-1][1]
            index = bisect_right(xs, x) - 1
            (ax, ay), (bx, by) = points[index], points[index + 1]
            return ay + (by - ay) * (x - ax) / (bx - ax)

        for index, (pw, ph, scale) in enumerate(self.sizes):
            plane = self.planes[index]
            value = values[index]
            low = ph if bottom is None else clamp(round(bottom / scale), 0, ph)
            for column in range(pw):
                if (column + 1) * scale <= xs[0] or column * scale >= xs[-1]:
                    continue
                first = height((column + 0.25) * scale) / scale
                second = height((column + 0.75) * scale) / scale
                full = max(0, math.ceil(max(first, second)))
                for row in range(max(0, int(min(first, second))), min(full, low)):
                    share = (clamp(row + 1 - first, 0.0, 1.0) + clamp(row + 1 - second, 0.0, 1.0)) / 2
                    if share > 0:
                        self._blend(plane, row * pw + column, value, share)
                if full < low:
                    start = full * pw + column
                    plane[start:start + (low - full) * pw:pw] = bytes((value,)) * (low - full)

    def disc(self, cx: float, cy: float, radius: float, color: str, alpha: float = 1.0) -> None:
        values = self.values(color)
        for index, (pw, ph, scale) in enumerate(self.sizes):
            plane = self.planes[index]
            value = values[index]
            pcx, pcy, pr = cx / scale, cy / scale, radius / scale
            left, right = max(0, int(pcx - pr - 1)), min(pw, int(pcx + pr + 2))
            for row in range(max(0, int(pcy - pr - 1)), min(ph, int(pcy + pr + 2))):
                dy = row + 0.5 - pcy
                base = row * pw
                for column in range(left, right):
                    dx = column + 0.5 - pcx
                    share = pr + 0.5 - math.sqrt(dx * dx + dy * dy)
                    if share > 0:
                        self._blend(plane, base + column, value, alpha * min(1.0, share))

    def polygon(self, points: list[tuple[float, float]], color: str, alpha: float = 1.0) -> None:
        """Многоугольник: точное покрытие по горизонтали, четыре подстроки по вертикали."""
        values = self.values(color)
        sub = self.SUB
        weight = 1 / sub
        for index, (pw, ph, scale) in enumerate(self.sizes):
            plane = self.planes[index]
            value = values[index]
            scaled = [(x / scale, y / scale) for x, y in points]
            edges = [(a, b) for a, b in zip(scaled, scaled[1:] + scaled[:1]) if a[1] != b[1]]
            if not edges:
                continue
            x0 = max(0, int(min(p[0] for p in scaled)))
            x1 = min(pw, math.ceil(max(p[0] for p in scaled)) + 1)
            if x1 <= x0:
                continue
            width = x1 - x0
            run = bytes((value,))
            for row in range(max(0, int(min(p[1] for p in scaled))), min(ph, math.ceil(max(p[1] for p in scaled)))):
                # Полностью покрытые точки внутри отрезков копятся разностями и
                # сворачиваются одной накопленной суммой; дробные края - отдельно.
                inner = [0.0] * (width + 1)
                edge: dict = {}
                for step in range(sub):
                    sy = row + (step + 0.5) * weight
                    cross = sorted(
                        ax + (sy - ay) * (bx - ax) / (by - ay)
                        for (ax, ay), (bx, by) in edges if (ay <= sy < by) or (by <= sy < ay)
                    )
                    for pair in range(0, len(cross) - 1, 2):
                        left, right = max(cross[pair], x0), min(cross[pair + 1], x1)
                        if right <= left:
                            continue
                        first, last = int(left), int(right)
                        if first == last:
                            edge[first - x0] = edge.get(first - x0, 0.0) + (right - left) * weight
                            continue
                        edge[first - x0] = edge.get(first - x0, 0.0) + (first + 1 - left) * weight
                        if min(last, x1) > first + 1:
                            inner[first + 1 - x0] += weight
                            inner[min(last, x1) - x0] -= weight
                        if last < x1:
                            edge[last - x0] = edge.get(last - x0, 0.0) + (right - last) * weight
                cover = list(accumulate(inner))
                for offset, extra in edge.items():
                    cover[offset] += extra
                base = row * pw + x0
                offset = 0
                while offset < width:
                    share = cover[offset]
                    if share >= 0.999 and alpha >= 1:
                        end = offset + 1
                        while end < width and cover[end] >= 0.999:
                            end += 1
                        plane[base + offset:base + end] = run * (end - offset)
                        offset = end
                        continue
                    if share > 0.002:
                        old = plane[base + offset]
                        plane[base + offset] = round(old + (value - old) * alpha * min(1.0, share))
                    offset += 1

    def block(self, index: int, x: int, y: int, width: int, height: int) -> bytes:
        pw = self.sizes[index][0]
        plane = self.planes[index]
        return b"".join(plane[(y + row) * pw + x:(y + row) * pw + x + width] for row in range(height))


def paint(canvas: Canvas, shapes: list[tuple], dx: float = 0, dy: float = 0) -> None:
    """Нарисовать фигуры описания сцены (то же описание даёт и SVG)."""
    for shape in shapes:
        kind = shape[0]
        if kind == "grad":
            _, top, bottom, stops = shape
            canvas.gradient(top, bottom, stops)
        elif kind == "rect":
            _, x0, y0, x1, y1, color = shape
            canvas.rect(int(x0 + dx), int(y0 + dy), int(x1 + dx), int(y1 + dy), color)
        elif kind == "ridge":
            _, points, color, bottom = shape
            canvas.ridge([(x + dx, y + dy) for x, y in points], color, bottom)
        elif kind == "disc":
            _, cx, cy, radius, color, alpha = shape
            canvas.disc(cx + dx, cy + dy, radius, color, alpha)
        else:
            _, points, color, alpha = shape
            canvas.polygon([(x + dx, y + dy) for x, y in points], color, alpha)


def svg_shapes(shapes: list[tuple], width: int, prefix: str, dx: float = 0, dy: float = 0) -> list[str]:
    """Те же фигуры в SVG - для обложек видео и превью."""
    out = []
    for number, shape in enumerate(shapes):
        kind = shape[0]
        if kind == "grad":
            _, top, bottom, stops = shape
            name = f"{prefix}{number}"
            marks = "".join(
                f'<stop offset="{op((y - top) / (bottom - top))}" stop-color="{color}"/>' for y, color in stops
            )
            out.append(
                f'<linearGradient id="{name}" gradientUnits="userSpaceOnUse" x1="0" y1="{top}" x2="0" '
                f'y2="{bottom}">{marks}</linearGradient>'
                f'<rect y="{top}" width="{width}" height="{bottom - top}" fill="url(#{name})"/>'
            )
        elif kind == "rect":
            _, x0, y0, x1, y1, color = shape
            out.append(f'<rect x="{num(x0 + dx)}" y="{num(y0 + dy)}" width="{num(x1 - x0)}" '
                       f'height="{num(y1 - y0)}" fill="{color}"/>')
        elif kind == "ridge":
            _, points, color, bottom = shape
            base = num((bottom if bottom is not None else 10000) + dy)
            path = "L".join(f"{num(x + dx)},{num(y + dy)}" for x, y in points)
            out.append(f'<path d="M{num(points[0][0] + dx)},{base}L{path}L{num(points[-1][0] + dx)},{base}Z" '
                       f'fill="{color}"/>')
        elif kind == "disc":
            _, cx, cy, radius, color, alpha = shape
            extra = f' opacity="{op(alpha)}"' if alpha < 1 else ""
            out.append(f'<circle cx="{num(cx + dx)}" cy="{num(cy + dy)}" r="{num(radius)}" fill="{color}"{extra}/>')
        else:
            _, points, color, alpha = shape
            extra = f' opacity="{op(alpha)}"' if alpha < 1 else ""
            path = "L".join(f"{num(x + dx)},{num(y + dy)}" for x, y in points)
            out.append(f'<path d="M{path}Z" fill="{color}"{extra}/>')
    return out


# -- PNG -----------------------------------------------------------------------


def png_chunk(kind: bytes, data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)


def canvas_png(canvas: Canvas) -> bytes:
    """PNG RGB из холста в режиме "rgb"."""
    width, height = canvas.width, canvas.height
    red, green, blue = canvas.planes
    rows = bytearray()
    for row in range(height):
        line = bytearray(width * 3)
        start = row * width
        line[0::3] = red[start:start + width]
        line[1::3] = green[start:start + width]
        line[2::3] = blue[start:start + width]
        rows += b"\x00" + line
    return b"".join((
        b"\x89PNG\r\n\x1a\n",
        png_chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)),
        png_chunk(b"IDAT", zlib.compress(bytes(rows), 9)),
        png_chunk(b"IEND", b""),
    ))


# -- поток битов ---------------------------------------------------------------


class BitWriter:
    """Поток битов старшим битом вперёд (H.264 и FLAC пишут одинаково)."""

    def __init__(self) -> None:
        self.chunks: list[bytes] = []
        self.bits: list[str] = []
        self.count = 0

    def u(self, width: int, value: int) -> None:
        if width:
            self.bits.append(format(value, f"0{width}b"))
            self.count += width

    def ue(self, value: int) -> None:
        code = value + 1
        length = code.bit_length()
        self.bits.append("0" * (length - 1) + format(code, "b"))
        self.count += 2 * length - 1

    def se(self, value: int) -> None:
        self.ue(2 * value - 1 if value > 0 else -2 * value)

    def text(self, bits: str) -> None:
        self.bits.append(bits)
        self.count += len(bits)

    def align(self) -> None:
        self.u(-self.count % 8, 0)

    def flush(self) -> None:
        text = "".join(self.bits)
        if text:
            self.chunks.append(int(text, 2).to_bytes(len(text) // 8, "big"))
        self.bits = []

    def raw(self, data: bytes) -> None:
        self.flush()
        self.chunks.append(data)
        self.count += 8 * len(data)

    def trailing(self) -> bytes:
        """Завершающий бит RBSP, выравнивание и готовые байты."""
        self.u(1, 1)
        self.align()
        self.flush()
        return b"".join(self.chunks)

    def data(self) -> bytes:
        self.align()
        self.flush()
        return b"".join(self.chunks)


# -- видео: H.264 Baseline в MP4 ------------------------------------------------
#
# Свой минимальный кодировщик. Сцены роликов устроены так, чтобы кадр почти
# целиком предсказывался точно: небо, вода и поля - строки одного цвета, стены
# - столбцы, а движутся только жёсткие фигуры по горизонтали на целое чётное
# число точек над фоном из одинаковых строк. Поэтому кодировщику хватает
# четырёх видов макроблоков без остатка: P_Skip, P_L0_16x16 с целым вектором,
# Intra16x16 (вертикаль, горизонталь, среднее) и I_PCM (точки как есть).
# Каждый блок проверяется: предсказание обязано совпасть с кадром точь-в-точь,
# иначе блок уходит в I_PCM. Фильтр деблокинга выключен, поэтому декодер
# восстанавливает кадр ровно таким, каким он был нарисован.


def nal_unit(kind: int, importance: int, payload: bytes) -> bytes:
    """NAL-блок с защитой от ложного стартового кода (0x000003)."""
    out = bytearray(((importance << 5) | kind,))
    zeros = 0
    for byte in payload:
        if zeros >= 2 and byte <= 3:
            out.append(3)
            zeros = 0
        out.append(byte)
        zeros = zeros + 1 if byte == 0 else 0
    return bytes(out)


class H264:
    """Кодировщик кадров одного ролика (кадры - Canvas в режиме "yuv")."""

    def __init__(self, width: int, height: int, fps: int) -> None:
        self.width, self.height, self.fps = width, height, fps
        self.mbw, self.mbh = width // 16, -(-height // 16)
        self.coded_height = self.mbh * 16
        self.samples: list[bytes] = []
        self.frame_num = 0

    def sps(self) -> bytes:
        bits = BitWriter()
        bits.u(8, 66)          # Baseline
        bits.u(8, 0xC0)        # constraint_set0 и constraint_set1: совместим с Constrained Baseline
        bits.u(8, 30)          # уровень 3.0
        bits.ue(0)             # seq_parameter_set_id
        bits.ue(4)             # log2_max_frame_num_minus4: номера кадров по модулю 256
        bits.ue(2)             # pic_order_cnt_type 2: порядок вывода = порядок декодирования
        bits.ue(1)             # max_num_ref_frames
        bits.u(1, 0)
        bits.ue(self.mbw - 1)
        bits.ue(self.mbh - 1)
        bits.u(1, 1)           # frame_mbs_only_flag
        bits.u(1, 1)           # direct_8x8_inference_flag
        crop = (self.coded_height - self.height) // 2
        bits.u(1, 1 if crop else 0)
        if crop:
            bits.ue(0)
            bits.ue(0)
            bits.ue(0)
            bits.ue(crop)
        bits.u(1, 1)           # VUI
        bits.u(1, 0)           # aspect_ratio_info_present_flag
        bits.u(1, 0)           # overscan_info_present_flag
        bits.u(1, 1)           # video_signal_type_present_flag
        bits.u(3, 5)
        bits.u(1, 0)           # ограниченный диапазон
        bits.u(1, 1)           # colour_description_present_flag: BT.709
        bits.u(8, 1)
        bits.u(8, 1)
        bits.u(8, 1)
        bits.u(1, 0)           # chroma_loc_info_present_flag
        bits.u(1, 1)           # timing_info_present_flag
        bits.u(32, 1)
        bits.u(32, 2 * self.fps)
        bits.u(1, 1)           # fixed_frame_rate_flag
        bits.u(1, 0)
        bits.u(1, 0)
        bits.u(1, 0)           # pic_struct_present_flag
        bits.u(1, 1)           # bitstream_restriction_flag
        bits.u(1, 1)
        bits.ue(0)
        bits.ue(0)
        bits.ue(10)
        bits.ue(10)
        bits.ue(0)             # max_num_reorder_frames: кадры выводятся сразу
        bits.ue(1)             # max_dec_frame_buffering
        return nal_unit(7, 3, bits.trailing())

    @staticmethod
    def pps() -> bytes:
        bits = BitWriter()
        bits.ue(0)
        bits.ue(0)
        bits.u(1, 0)           # CAVLC
        bits.u(1, 0)
        bits.ue(0)             # одна группа срезов
        bits.ue(0)
        bits.ue(0)
        bits.u(1, 0)
        bits.u(2, 0)
        bits.se(0)
        bits.se(0)
        bits.se(0)
        bits.u(1, 1)           # deblocking_filter_control_present_flag
        bits.u(1, 0)           # constrained_intra_pred_flag
        bits.u(1, 0)
        return nal_unit(8, 3, bits.trailing())

    # -- блоки и предсказания --------------------------------------------------

    def target(self, frame: Canvas, mx: int, my: int) -> tuple[bytes, bytes, bytes]:
        return (frame.block(0, mx * 16, my * 16, 16, 16), frame.block(1, mx * 8, my * 8, 8, 8),
                frame.block(2, mx * 8, my * 8, 8, 8))

    def reference(self, frame: Canvas, mx: int, my: int, mv: tuple[int, int]) -> tuple[bytes, bytes, bytes]:
        """Блок опорного кадра со смещением mv (целые чётные точки яркости)."""
        out = []
        for index, size in ((0, 16), (1, 8), (2, 8)):
            pw, ph, scale = frame.sizes[index]
            x, y = mx * size + mv[0] // scale, my * size + mv[1] // scale
            if 0 <= x and x + size <= pw and 0 <= y and y + size <= ph:
                out.append(frame.block(index, x, y, size, size))
                continue
            plane = frame.planes[index]
            rows = []
            for row in range(size):
                line = clamp(y + row, 0, ph - 1) * pw
                rows.append(bytes(plane[line + clamp(x + column, 0, pw - 1)] for column in range(size)))
            out.append(b"".join(rows))
        return out[0], out[1], out[2]

    @staticmethod
    def edges(frame: Canvas, index: int, x: int, y: int, size: int) -> tuple[bytes | None, bytes | None]:
        pw = frame.sizes[index][0]
        plane = frame.planes[index]
        top = bytes(plane[(y - 1) * pw + x:(y - 1) * pw + x + size]) if y > 0 else None
        left = bytes(plane[(y + row) * pw + x - 1] for row in range(size)) if x > 0 else None
        return top, left

    def intra(self, frame: Canvas, mx: int, my: int, block: tuple[bytes, bytes, bytes]) -> tuple[int, int] | None:
        """Режимы Intra16x16 (яркость, цветность), точно дающие блок, или None."""
        luma = block[0]
        top, left = self.edges(frame, 0, mx * 16, my * 16, 16)
        luma_mode = None
        if top is not None and luma == top * 16:
            luma_mode = 0
        elif left is not None and luma == b"".join(bytes((value,)) * 16 for value in left):
            luma_mode = 1
        else:
            if top is not None and left is not None:
                dc = (sum(top) + sum(left) + 16) >> 5
            elif top is not None:
                dc = (sum(top) + 8) >> 4
            elif left is not None:
                dc = (sum(left) + 8) >> 4
            else:
                dc = 128
            if luma == bytes((dc,)) * 256:
                luma_mode = 2
        if luma_mode is None:
            return None
        for chroma_mode in (0, 1, 2):
            if all(self.chroma(frame, index, mx, my, chroma_mode) == block[index] for index in (1, 2)):
                return luma_mode, chroma_mode
        return None

    def chroma(self, frame: Canvas, index: int, mx: int, my: int, mode: int) -> bytes | None:
        top, left = self.edges(frame, index, mx * 8, my * 8, 8)
        if mode == 1:
            return None if left is None else b"".join(bytes((value,)) * 8 for value in left)
        if mode == 2:
            return None if top is None else top * 8
        rows = [bytearray(8) for _ in range(8)]
        for xo, yo in ((0, 0), (4, 0), (0, 4), (4, 4)):
            above = sum(top[xo:xo + 4]) if top is not None else None
            beside = sum(left[yo:yo + 4]) if left is not None else None
            if (xo, yo) in ((0, 0), (4, 4)):
                if above is not None and beside is not None:
                    dc = (above + beside + 4) >> 3
                elif beside is not None:
                    dc = (beside + 2) >> 2
                elif above is not None:
                    dc = (above + 2) >> 2
                else:
                    dc = 128
            elif (xo, yo) == (4, 0):
                dc = (above + 2) >> 2 if above is not None else (beside + 2) >> 2 if beside is not None else 128
            else:
                dc = (beside + 2) >> 2 if beside is not None else (above + 2) >> 2 if above is not None else 128
            for row in range(yo, yo + 4):
                rows[row][xo:xo + 4] = bytes((dc,)) * 4
        return b"".join(bytes(row) for row in rows)

    # -- векторы движения (8.4.1.3) ---------------------------------------------

    def neighbours(self, motion: dict, mx: int, my: int) -> list[tuple[bool, int, tuple[int, int]]]:
        """Соседи A, B, C (или D): доступен ли, refIdx и вектор."""
        def take(x: int, y: int) -> tuple[bool, int, tuple[int, int]]:
            if x < 0 or y < 0 or x >= self.mbw:
                return False, -1, (0, 0)
            vector = motion.get((x, y))
            return (True, -1, (0, 0)) if vector is None else (True, 0, vector)

        a, b, c = take(mx - 1, my), take(mx, my - 1), take(mx + 1, my - 1)
        if not c[0]:
            c = take(mx - 1, my - 1)
        if not b[0] and not c[0] and a[0]:
            b = c = a
        return [a, b, c]

    def predicted(self, motion: dict, mx: int, my: int) -> tuple[int, int]:
        a, b, c = self.neighbours(motion, mx, my)
        matching = [n for n in (a, b, c) if n[1] == 0]
        if len(matching) == 1:
            return matching[0][2]
        return tuple(sorted((a[2][axis], b[2][axis], c[2][axis]))[1] for axis in (0, 1))

    def skip_vector(self, motion: dict, mx: int, my: int) -> tuple[int, int]:
        a, b, _ = self.neighbours(motion, mx, my)
        if mx == 0 or my == 0:
            return 0, 0
        if (a[1] == 0 and a[2] == (0, 0)) or (b[1] == 0 and b[2] == (0, 0)):
            return 0, 0
        return self.predicted(motion, mx, my)

    # -- кадры -----------------------------------------------------------------

    @staticmethod
    def coeff_token(bits: BitWriter, pcm: set, mx: int, my: int) -> None:
        """coeff_token без коэффициентов для Intra16x16DCLevel: nC по соседям."""
        counts = [16 if key in pcm else 0 for key, ok in (((mx - 1, my), mx > 0), ((mx, my - 1), my > 0)) if ok]
        n = (counts[0] + counts[1] + 1) >> 1 if len(counts) == 2 else (counts[0] if counts else 0)
        bits.text("1" if n < 2 else "11" if n < 4 else "1111" if n < 8 else "000011")

    def header(self, bits: BitWriter, idr: bool) -> None:
        bits.ue(0)
        bits.ue(7 if idr else 5)
        bits.ue(0)
        bits.u(8, self.frame_num % 256)
        if idr:
            bits.ue(0)
        else:
            bits.u(1, 0)       # num_ref_idx_active_override_flag
            bits.u(1, 0)       # ref_pic_list_modification_flag_l0
        if idr:
            bits.u(1, 0)
            bits.u(1, 0)
        else:
            bits.u(1, 0)       # adaptive_ref_pic_marking_mode_flag
        bits.se(0)             # slice_qp_delta
        bits.ue(1)             # disable_deblocking_filter_idc

    def write_intra(self, bits: BitWriter, frame: Canvas, pcm: set, mx: int, my: int,
                    block: tuple[bytes, bytes, bytes], base: int) -> None:
        modes = self.intra(frame, mx, my, block)
        if modes:
            bits.ue(base + 1 + modes[0])
            bits.ue(modes[1])
            bits.se(0)
            self.coeff_token(bits, pcm, mx, my)
        else:
            bits.ue(base + 25)
            bits.align()
            bits.raw(b"".join(block))
            pcm.add((mx, my))

    def idr(self, frame: Canvas) -> None:
        self.frame_num = 0
        bits = BitWriter()
        self.header(bits, True)
        pcm: set = set()
        for my in range(self.mbh):
            for mx in range(self.mbw):
                self.write_intra(bits, frame, pcm, mx, my, self.target(frame, mx, my), 0)
        self.samples.append(nal_unit(5, 3, bits.trailing()))

    def inter(self, frame: Canvas, previous: Canvas, dirty: set, vectors: list[tuple[int, int]]) -> None:
        self.frame_num += 1
        bits = BitWriter()
        self.header(bits, False)
        if not dirty:
            # Кадр не изменился: все макроблоки пропущены одной серией.
            bits.ue(self.mbw * self.mbh)
            self.samples.append(nal_unit(1, 2, bits.trailing()))
            return
        motion: dict = {}
        pcm: set = set()
        run = 0
        for my in range(self.mbh):
            for mx in range(self.mbw):
                key = (mx, my)
                # Нулевой сосед слева или сверху (или край кадра) сразу даёт
                # нулевой вектор P_Skip (8.4.1.1); полный вывод нужен редко.
                if mx == 0 or my == 0 or motion.get((mx - 1, my)) == (0, 0) or motion.get((mx, my - 1)) == (0, 0):
                    skip = (0, 0)
                else:
                    skip = self.skip_vector(motion, mx, my)
                if key not in dirty and skip == (0, 0):
                    motion[key] = skip
                    run += 1
                    continue
                block = self.target(frame, mx, my)
                if self.reference(previous, mx, my, skip) == block:
                    motion[key] = skip
                    run += 1
                    continue
                bits.ue(run)
                run = 0
                guess = self.predicted(motion, mx, my)
                for vector in [(0, 0), *vectors]:
                    if self.reference(previous, mx, my, vector) == block:
                        bits.ue(0)     # P_L0_16x16
                        bits.se((vector[0] - guess[0]) * 4)
                        bits.se((vector[1] - guess[1]) * 4)
                        bits.ue(0)     # coded_block_pattern 0
                        motion[key] = vector
                        break
                else:
                    self.write_intra(bits, frame, pcm, mx, my, block, 5)
                    motion[key] = None
        if run:
            bits.ue(run)
        self.samples.append(nal_unit(1, 2, bits.trailing()))


def mp4_box(kind: bytes, *parts: bytes) -> bytes:
    body = b"".join(parts)
    return struct.pack(">I", 8 + len(body)) + kind + body


def mp4_full(kind: bytes, version: int, flags: int, *parts: bytes) -> bytes:
    return mp4_box(kind, struct.pack(">I", (version << 24) | flags), *parts)


def mp4_file(encoder: H264, moment: int) -> bytes:
    """Файл MP4: ftyp, moov перед mdat (воспроизведение начинается сразу)."""
    width, height, fps = encoder.width, encoder.height, encoder.fps
    sps, pps = encoder.sps(), encoder.pps()
    samples = [struct.pack(">I", len(sample)) + sample for sample in encoder.samples]
    count = len(samples)
    stamp = (moment + 2082844800) & 0xFFFFFFFF   # секунды от 1904-01-01
    duration_ms = count * 1000 // fps
    matrix = struct.pack(">9I", 0x10000, 0, 0, 0, 0x10000, 0, 0, 0, 0x40000000)
    avcc = mp4_box(b"avcC", bytes((1, 66, 0xC0, 30, 0xFF, 0xE1)), struct.pack(">H", len(sps)), sps,
                   b"\x01", struct.pack(">H", len(pps)), pps)
    colour = mp4_box(b"colr", b"nclx", struct.pack(">HHHB", 1, 1, 1, 0))
    entry = mp4_box(
        b"avc1", b"\x00" * 6, struct.pack(">H", 1), b"\x00" * 16, struct.pack(">HH", width, height),
        struct.pack(">II", 0x00480000, 0x00480000), b"\x00" * 4, struct.pack(">H", 1), b"\x00" * 32,
        struct.pack(">Hh", 0x18, -1), avcc, colour,
    )

    def moov(offset: int) -> bytes:
        stbl = mp4_box(
            b"stbl",
            mp4_full(b"stsd", 0, 0, struct.pack(">I", 1), entry),
            mp4_full(b"stts", 0, 0, struct.pack(">III", 1, count, 1000)),
            mp4_full(b"stss", 0, 0, struct.pack(">II", 1, 1)),
            mp4_full(b"stsc", 0, 0, struct.pack(">IIII", 1, 1, count, 1)),
            mp4_full(b"stsz", 0, 0, struct.pack(">II", 0, count), *(struct.pack(">I", len(s)) for s in samples)),
            mp4_full(b"stco", 0, 0, struct.pack(">II", 1, offset)),
        )
        minf = mp4_box(
            b"minf", mp4_full(b"vmhd", 0, 1, b"\x00" * 8),
            mp4_box(b"dinf", mp4_full(b"dref", 0, 0, struct.pack(">I", 1), mp4_full(b"url ", 0, 1))), stbl,
        )
        mdia = mp4_box(
            b"mdia",
            mp4_full(b"mdhd", 0, 0, struct.pack(">IIIIHH", stamp, stamp, fps * 1000, count * 1000, 0x55C4, 0)),
            mp4_full(b"hdlr", 0, 0, b"\x00" * 4, b"vide", b"\x00" * 12, b"VideoHandler\x00"),
            minf,
        )
        trak = mp4_box(
            b"trak",
            mp4_full(b"tkhd", 0, 3, struct.pack(">IIIII", stamp, stamp, 1, 0, duration_ms), b"\x00" * 8,
                     struct.pack(">hhhH", 0, 0, 0, 0), matrix, struct.pack(">II", width << 16, height << 16)),
            mdia,
        )
        mvhd = mp4_full(b"mvhd", 0, 0, struct.pack(">IIII", stamp, stamp, 1000, duration_ms),
                        struct.pack(">IH", 0x10000, 0x100), b"\x00" * 10, matrix, b"\x00" * 24,
                        struct.pack(">I", 2))
        return mp4_box(b"moov", mvhd, trak)

    ftyp = mp4_box(b"ftyp", b"isom", struct.pack(">I", 512), b"isomiso2avc1mp41")
    head = len(ftyp) + len(moov(0)) + 8
    return ftyp + moov(head) + mp4_box(b"mdat", *samples)


@dataclass
class Sprite:
    """Жёсткая фигура ролика: едет по горизонтали в своей полосе строк."""

    shapes: list
    width: int
    lane: tuple[int, int]
    x: int
    step: int
    every: int

    def at(self, frame: int) -> int:
        return self.x + self.step * (frame // self.every)


@dataclass
class Clip:
    key: str
    width: int
    height: int
    fps: int
    frames: int
    background: list
    sprites: list


def clip_frames(clip: Clip):
    """Кадры ролика (Canvas высотой, кратной 16): фон рисуется один раз, фигуры -
    один раз каждая, дальше кадр собирается вставкой готовых полос."""
    coded_height = -(-clip.height // 16) * 16
    ground = Canvas(clip.width, coded_height)
    paint(ground, clip.background)
    tiles = []
    for sprite in clip.sprites:
        top, bottom = sprite.lane
        tile = Canvas(sprite.width, bottom - top)
        for index, (pw, ph, scale) in enumerate(tile.sizes):
            source, full = ground.planes[index], ground.sizes[index][0]
            for row in range(ph):
                value = source[(top // scale + row) * full + max(0, sprite.x) // scale]
                tile.planes[index][row * pw:(row + 1) * pw] = bytes((value,)) * pw
        paint(tile, sprite.shapes, 0, -top)
        tiles.append(tile)

    def compose(frame_index: int) -> Canvas:
        frame = ground.copy()
        for sprite, tile in zip(clip.sprites, tiles):
            x, top = sprite.at(frame_index), sprite.lane[0]
            for index, (pw, ph, scale) in enumerate(frame.sizes):
                tw, th, _ = tile.sizes[index]
                px, py = x // scale, top // scale
                first, last = max(0, -px), min(tw, pw - px)
                if last <= first:
                    continue
                target, source = frame.planes[index], tile.planes[index]
                for row in range(th):
                    line = (py + row) * pw + px
                    target[line + first:line + last] = source[row * tw + first:row * tw + last]
        return frame

    for frame_index in range(clip.frames):
        yield compose(frame_index)


def clip_video(clip: Clip, moment: int) -> bytes:
    """Ролик целиком. Кодировщику сразу сказано, какие макроблоки изменились
    (полосы движущихся фигур) и какими векторами их можно предсказать."""
    encoder = H264(clip.width, clip.height, clip.fps)
    previous = None
    for frame_index, frame in enumerate(clip_frames(clip)):
        if previous is None:
            encoder.idr(frame)
            previous = frame
            continue
        dirty: set = set()
        vectors: list[tuple[int, int]] = []
        for sprite in clip.sprites:
            old, new = sprite.at(frame_index - 1), sprite.at(frame_index)
            if old == new:
                continue
            vectors.append((old - new, 0))
            left, right = min(old, new), max(old, new) + sprite.width
            for my in range(sprite.lane[0] // 16, -(-sprite.lane[1] // 16)):
                for mx in range(max(0, left // 16), min(encoder.mbw, -(-right // 16))):
                    dirty.add((mx, my))
        encoder.inter(frame, previous, dirty, sorted(set(vectors)))
        previous = frame
    return mp4_file(encoder, moment)


# -- звук: FLAC ----------------------------------------------------------------


def _crc_table(poly: int, width: int) -> list[int]:
    top = 1 << (width - 1)
    mask = (1 << width) - 1
    table = []
    for byte in range(256):
        value = byte << (width - 8)
        for _ in range(8):
            value = ((value << 1) ^ poly) & mask if value & top else (value << 1) & mask
        table.append(value)
    return table


CRC8_TABLE = _crc_table(0x07, 8)
CRC16_TABLE = _crc_table(0x8005, 16)


def crc8(data: bytes) -> int:
    value = 0
    for byte in data:
        value = CRC8_TABLE[value ^ byte]
    return value


def crc16(data: bytes) -> int:
    value = 0
    for byte in data:
        value = ((value << 8) & 0xFFFF) ^ CRC16_TABLE[(value >> 8) ^ byte]
    return value


def utf8_number(value: int) -> bytes:
    return chr(value).encode("utf-8") if value < 0xD800 else struct.pack(">I", value)


def rice_choice(total: int, count: int) -> tuple[int, int]:
    """Параметр Райса для отрезка по сумме сложенных остатков и оценка цены в битах.

    Цена считается приближённо (сумма сдвигов ~ сдвиг суммы): выбор от этого
    почти не страдает, а считать её по каждому отсчёту было самой медленной
    частью сборки.
    """
    guess = min(14, max(0, (total // max(1, count)).bit_length() - 1))
    best = None
    for parameter in (max(0, guess - 1), guess, min(14, guess + 1)):
        cost = count * (parameter + 1) + (total >> parameter)
        if best is None or cost < best[1]:
            best = (parameter, cost)
    return best


LPC_ORDER, LPC_PRECISION = 12, 15


def lpc_coefficients(block: list[int]) -> tuple[list[int], int] | None:
    """Коэффициенты линейного предсказания (Левинсон - Дурбин) в целых числах.

    Автокорреляция считается в целых, рекурсия - только сложением, умножением и
    делением, поэтому коэффициенты одинаковы на любой платформе.
    """
    order = LPC_ORDER
    if len(block) <= 4 * order:
        return None
    lags = [float(sum(a * b for a, b in zip(block, block[lag:]))) for lag in range(order + 1)]
    if lags[0] <= 0:
        return None
    error = lags[0]
    coefs: list[float] = []
    for index in range(order):
        acc = lags[index + 1] - sum(coefs[j] * lags[index - j] for j in range(index))
        reflection = acc / error
        coefs = [coefs[j] - reflection * coefs[index - 1 - j] for j in range(index)] + [reflection]
        error *= 1 - reflection * reflection
        if error <= 0:
            return None
    largest = max(abs(value) for value in coefs)
    if largest == 0:
        return None
    exponent = math.frexp(largest)[1]
    shift = clamp(LPC_PRECISION - 1 - exponent, 0, 15)
    limit = (1 << (LPC_PRECISION - 1)) - 1
    return [clamp(round(value * (1 << shift)), -limit - 1, limit) for value in coefs], shift


def lpc_residual(block: list[int], coefs: list[int], shift: int) -> list[int]:
    order = len(coefs)
    count = len(block) - order
    sums = [0] * count
    for index, coef in enumerate(coefs):
        if coef:
            sums = [total + coef * value for total, value in zip(sums, block[order - 1 - index:order - 1 - index + count])]
    return [value - (total >> shift) for value, total in zip(block[order:], sums)]


def rice_partitions(tail: list[int], size: int, order: int) -> tuple[int, int, list[int]] | None:
    """Лучшее разбиение остатка на отрезки Райса: (цена, порядок разбиения, параметры)."""
    folded = [value << 1 if value >= 0 else ((-value) << 1) - 1 for value in tail]
    prefix = list(accumulate(folded, initial=0))
    best = None
    for partition in range(5):
        if size % (1 << partition) or (size >> partition) <= order:
            break
        part = size >> partition
        cost, parameters, start = 0, [], 0
        for index in range(1 << partition):
            length = part - (order if index == 0 else 0)
            parameter, price = rice_choice(prefix[start + length] - prefix[start], length)
            parameters.append(parameter)
            cost += price + 4
            start += length
        if best is None or cost < best[0]:
            best = (cost, partition, parameters)
    return best


def flac_subframe(bits: BitWriter, block: list[int]) -> None:
    if all(value == block[0] for value in block):
        bits.u(8, 0)
        bits.u(16, block[0] & 0xFFFF)
        return
    size = len(block)
    residuals = [block]
    for _ in range(4):
        last = residuals[-1]
        residuals.append([b - a for a, b in zip(last, last[1:])])
    choice = None
    for order in range(5):
        found = rice_partitions(residuals[order], size, order)
        if found and (choice is None or found[0] + 16 * order < choice[0]):
            choice = (found[0] + 16 * order, ("fixed", order), found[1], found[2], residuals[order])
    model = lpc_coefficients(block)
    if model:
        coefs, shift = model
        tail = lpc_residual(block, coefs, shift)
        found = rice_partitions(tail, size, LPC_ORDER)
        extra = 16 * LPC_ORDER + 9 + LPC_PRECISION * LPC_ORDER
        if found and found[0] + extra < choice[0]:
            choice = (found[0] + extra, ("lpc", coefs, shift), found[1], found[2], tail)
    _, model, partition, parameters, tail = choice
    if model[0] == "fixed":
        order = model[1]
        bits.u(8, 0x10 | (order << 1))
        for value in block[:order]:
            bits.u(16, value & 0xFFFF)
    else:
        _, coefs, shift = model
        order = len(coefs)
        bits.u(8, 0x40 | ((order - 1) << 1))
        for value in block[:order]:
            bits.u(16, value & 0xFFFF)
        bits.u(4, LPC_PRECISION - 1)
        bits.u(5, shift)
        for coef in coefs:
            bits.u(LPC_PRECISION, coef & ((1 << LPC_PRECISION) - 1))
    bits.u(2, 0)
    bits.u(4, partition)
    part = len(block) >> partition
    start = 0
    pieces = []
    for index, parameter in enumerate(parameters):
        length = part - (order if index == 0 else 0)
        pieces.append(format(parameter, "04b"))
        mask = (1 << parameter) - 1
        for value in tail[start:start + length]:
            folded = value << 1 if value >= 0 else ((-value) << 1) - 1
            low = format(folded & mask, f"0{parameter}b") if parameter else ""
            pieces.append("0" * (folded >> parameter) + "1" + low)
        start += length
    bits.text("".join(pieces))


FLAC_RATES = {8000: 0b0100, 16000: 0b0101, 22050: 0b0110, 24000: 0b0111, 32000: 0b1000, 44100: 0b1001,
              48000: 0b1010}


def flac_file(samples: list[int], rate: int) -> bytes:
    """FLAC, моно, 16 бит: фиксированные предсказатели и коды Райса."""
    block_size = 4096
    frames = []
    for number, start in enumerate(range(0, len(samples), block_size)):
        block = samples[start:start + block_size]
        head = BitWriter()
        head.u(16, 0xFFF8)
        head.u(4, 0b1100 if len(block) == block_size else 0b0111)
        head.u(4, FLAC_RATES[rate])
        head.u(4, 0)
        head.u(3, 0b100)
        head.u(1, 0)
        header = head.data() + utf8_number(number)
        if len(block) != block_size:
            header += struct.pack(">H", len(block) - 1)
        header += bytes((crc8(header),))
        body = BitWriter()
        flac_subframe(body, block)
        frame = header + body.data()
        frames.append(frame + struct.pack(">H", crc16(frame)))
    info = BitWriter()
    info.u(16, block_size)
    info.u(16, block_size)
    info.u(24, min(len(frame) for frame in frames))
    info.u(24, max(len(frame) for frame in frames))
    info.u(20, rate)
    info.u(3, 0)
    info.u(5, 15)
    info.u(36, len(samples))
    digest = hashlib.md5(struct.pack(f"<{len(samples)}h", *samples)).digest()
    streaminfo = info.data() + digest
    return b"fLaC" + bytes((0x80,)) + len(streaminfo).to_bytes(3, "big") + streaminfo + b"".join(frames)


class Voices:
    """Простейший синтезатор: таблица одного периода, огибающая, сумма голосов."""

    SIZE = 4096

    def __init__(self, rate: int, seconds: float) -> None:
        self.rate = rate
        self.buffer = [0.0] * int(rate * seconds)
        self.sine = [dsin(TAU * index / self.SIZE) for index in range(self.SIZE)]

    def table(self, harmonics: tuple[float, ...]) -> tuple[list[float], list[float]]:
        """Период волны и наклоны между соседними точками (для интерполяции)."""
        size, sine = self.SIZE, self.sine
        wave = [sum(level * sine[(index * (number + 1)) % size] for number, level in enumerate(harmonics))
                for index in range(size)]
        return wave, [(wave[(index + 1) % size] - wave[index]) / 65536 for index in range(size)]

    def note(self, table: tuple[list[float], list[float]], frequency: float, start: float, length: float,
             level: float, attack: float = 0.004, decay: float = 0.35) -> None:
        begin = int(start * self.rate)
        count = min(int(length * self.rate), len(self.buffer) - begin)
        if count <= 0:
            return
        rise = max(1, int(attack * self.rate))
        factor = dexp(-1 / (decay * self.rate))
        step = round(frequency * self.SIZE * 65536 / self.rate)
        mask = self.SIZE - 1
        points, slopes = table
        # Линейная интерполяция между точками таблицы: без неё ошибка фазы даёт
        # шум, который не предсказать, и FLAC сжимает звук вдвое хуже.
        wave = [points[(phase >> 16) & mask] + slopes[(phase >> 16) & mask] * (phase & 0xFFFF)
                for phase in range(0, count * step, step)]
        envelope = [level * index / rise for index in range(min(rise, count))]
        if count > rise:
            envelope += list(accumulate(repeat(factor, count - rise - 1), operator.mul, initial=level))
        # Короткий спад в самом конце: без щелчка при обрыве ноты.
        fade = min(count, int(0.02 * self.rate))
        for index in range(fade):
            envelope[count - 1 - index] *= index / fade
        buffer = self.buffer
        for index in range(count):
            buffer[begin + index] += wave[index] * envelope[index]

    def samples(self, peak: float = 0.7) -> list[int]:
        loudest = max(1e-9, max(abs(value) for value in self.buffer))
        scale = 32767 * peak / loudest
        return [clamp(round(value * scale), -32768, 32767) for value in self.buffer]


NOTE_A4 = 440.0


def note_pitch(semitones: int) -> float:
    """Частота ноты в полутонах от ля первой октавы (только умножения)."""
    value = NOTE_A4
    ratio = 1.0594630943592953
    for _ in range(abs(semitones)):
        value = value * ratio if semitones > 0 else value / ratio
    return value


SCALES = ((0, 2, 4, 7, 9, 12, 14, 16), (0, 2, 3, 7, 8, 12, 14, 15), (0, 4, 5, 7, 11, 12, 16, 17),
          (0, 2, 5, 7, 9, 12, 14, 17))


def sound(kind: str, rng: Rng, rate: int) -> list[int]:
    """Короткие звуки медиатеки: звуковой логотип, сигнал, заставка подкаста."""
    root = rng.randint(-9, -2)
    scale = rng.choice(SCALES)
    # Лёгкая расстройка, темп и затухание от зерна: даже одинаковые ноты у двух
    # установок не дают одинаковых файлов.
    tune = 1 + rng.uniform(-0.015, 0.015)
    ring = rng.uniform(0.85, 1.2)

    def pitch(semitones: int) -> float:
        return note_pitch(semitones) * tune

    # Тембры намеренно простые (две-три гармоники): такой звук хорошо
    # предсказывается, и FLAC сжимает его в несколько раз.
    if kind == "logo":
        voices = Voices(rate, 2.8)
        bell = voices.table((1.0, 0.0, 0.1))
        notes = sorted(rng.sample(scale[1:7], 3))
        gap = rng.uniform(0.15, 0.21)
        for index, step in enumerate((0, *notes)):
            voices.note(bell, pitch(root + 12 + step), 0.05 + index * gap, 2.4 - index * 0.2, 0.55,
                        decay=0.55 * ring)
        voices.note(voices.table((1.0, 0.12)), pitch(root), 0.05, 2.7, 0.28, attack=0.25, decay=1.1 * ring)
        return voices.samples()
    if kind == "chime":
        voices = Voices(rate, 1.6)
        bell = voices.table((1.0, 0.0, 0.12))
        first, second = rng.choice(((4, 0), (7, 4), (9, 4), (12, 7)))
        later = rng.uniform(0.16, 0.24)
        voices.note(bell, pitch(root + 24 + first), 0.02, 1.0, 0.6, decay=0.35 * ring)
        voices.note(bell, pitch(root + 24 + second), later, 1.58 - later, 0.6, decay=0.45 * ring)
        return voices.samples()
    voices = Voices(rate, 4.8)
    pad = voices.table((1.0, 0.15))
    pluck = voices.table((1.0, 0.35, 0.1))
    for step in (0, scale[3]):
        voices.note(pad, pitch(root + step), 0.0, 4.8, 0.22, attack=1.0, decay=3.0)
    beat = 60 / rng.choice((92, 100, 108))
    for index in range(int(4.4 / beat)):
        voices.note(pluck, pitch(root - 12 + (0, 0, scale[3], scale[2])[index % 4]), index * beat, beat * 0.95,
                    0.35, decay=0.18)
    for index, step in enumerate(rng.sample(scale[3:], 3)):
        voices.note(pluck, pitch(root + 12 + step), 1.2 + 2 * index * beat, beat * 1.8, 0.28, decay=0.28)
    return voices.samples(0.62)


# -- документы: PDF ------------------------------------------------------------
#
# Документ описан списком фигур, и из того же списка получаются и страницы PDF, и
# превью первой страницы в SVG. Шрифты - стандартные Helvetica, без встраивания;
# текст в кодировке WinAnsi, поэтому документы англоязычные.


def pdf_text(value: str) -> str:
    data = value.encode("cp1252", "replace")
    out = []
    for byte in data:
        char = chr(byte)
        if char in "\\()":
            out.append("\\" + char)
        elif 32 <= byte < 127:
            out.append(char)
        else:
            out.append(f"\\{byte:03o}")
    return "".join(out)


def pdf_color(color: str) -> str:
    return " ".join(op(part / 255) or "0" for part in rgb(color))


def pdf_page_stream(items: list[tuple], height: float) -> bytes:
    lines = []
    for item in items:
        kind = item[0]
        if kind == "rect":
            _, x, y, w, h, color = item
            lines.append(f"{pdf_color(color)} rg {num(x)} {num(height - y - h)} {num(w)} {num(h)} re f")
        elif kind == "poly":
            _, points, color = item
            path = " ".join(f"{num(px)} {num(height - py)} {'m' if i == 0 else 'l'}" for i, (px, py) in enumerate(points))
            lines.append(f"{pdf_color(color)} rg {path} h f")
        elif kind == "line":
            _, x0, y0, x1, y1, width, color = item
            lines.append(f"{pdf_color(color)} RG {num(width)} w {num(x0)} {num(height - y0)} m "
                         f"{num(x1)} {num(height - y1)} l S")
        else:
            _, x, y, size, bold, color, value = item
            font = "F2" if bold else "F1"
            lines.append(f"BT /{font} {num(size)} Tf {pdf_color(color)} rg {num(x)} {num(height - y)} Td "
                         f"({pdf_text(value)}) Tj ET")
    return ("\n".join(lines) + "\n").encode("latin-1")


def pdf_file(pages: list[list[tuple]], title: str, moment: dt.datetime) -> bytes:
    """PDF 1.4: страницы A4, несжатые потоки, верная таблица смещений."""
    width, height = 595, 842
    objects: list[bytes] = []
    kids = []
    stamp = moment.strftime("D:%Y%m%d%H%M%SZ")
    objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    objects.append(b"")  # дерево страниц - после того, как станут известны номера
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
    objects.append(f"<< /Title ({pdf_text(title)}) /CreationDate ({stamp}) /ModDate ({stamp}) >>".encode("latin-1"))
    for items in pages:
        # Потоки страниц не сжимаются: файл чуть больше, зато его байты не
        # зависят от сборки zlib и одинаковы на любом FRONT.
        stream = pdf_page_stream(items, height)
        objects.append(b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream")
        content = len(objects)
        objects.append(
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {width} {height}] "
            f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {content} 0 R >>".encode("latin-1")
        )
        kids.append(len(objects))
    objects[1] = f"<< /Type /Pages /Kids [{' '.join(f'{kid} 0 R' for kid in kids)}] /Count {len(kids)} >>".encode()
    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for number, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % number + body + b"\nendobj\n"
    table = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
    for offset in offsets:
        out += b"%010d 00000 n \n" % offset
    out += b"trailer\n<< /Size %d /Root 1 0 R /Info 5 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objects) + 1, table)
    return bytes(out)


def page_svg(items: list[tuple], title: str) -> bytes:
    """Превью страницы A4 в SVG по тому же списку фигур."""
    parts = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 595 842" width="595" height="842" role="img" '
        f'aria-label="{esc(title)}">',
        f"<title>{esc(title)}</title>",
        '<rect width="595" height="842" fill="#ffffff"/>',
    ]
    for item in items:
        kind = item[0]
        if kind == "rect":
            _, x, y, w, h, color = item
            parts.append(f'<rect x="{num(x)}" y="{num(y)}" width="{num(w)}" height="{num(h)}" fill="{color}"/>')
        elif kind == "poly":
            _, points, color = item
            parts.append(f'<path d="M{"L".join(f"{num(px)},{num(py)}" for px, py in points)}Z" fill="{color}"/>')
        elif kind == "line":
            _, x0, y0, x1, y1, width, color = item
            parts.append(f'<path d="M{num(x0)},{num(y0)}L{num(x1)},{num(y1)}" stroke="{color}" '
                         f'stroke-width="{num(width)}" fill="none"/>')
        else:
            _, x, y, size, bold, color, value = item
            weight = ' font-weight="700"' if bold else ""
            parts.append(f'<text x="{num(x)}" y="{num(y)}" font-family="Helvetica, Arial, sans-serif" '
                         f'font-size="{num(size)}" fill="{color}"{weight}>{esc(value)}</text>')
    parts.append("</svg>")
    return ("\n".join(parts) + "\n").encode("utf-8")


# -- сцены роликов -------------------------------------------------------------
#
# Ролик 640x360 (кодируется 640x368), 24 кадра в секунду, 6 секунд. Небо и вода
# - градиент по строкам, всё неподвижное (солнце, берег, дома) стоит вне полос,
# по которым едут фигуры: так каждая полоса состоит из строк одного цвета, и
# сдвиг фигуры предсказывается вектором движения без остатка.

CLIP_WIDTH, CLIP_HEIGHT, CLIP_FPS, CLIP_FRAMES = 640, 360, 24, 144


def sailboat(mood: dict, rng: Rng) -> tuple[list, int]:
    """Парусник шириной около 60 точек, ватерлиния на y = 262."""
    hull = mix(mood["near"], "#000000", 0.25)
    sail = mix("#ffffff", mood["sky"][2], 0.25)
    water = 262
    shapes = [
        ("poly", [(4, water - 9), (58, water - 9), (50, water), (12, water)], hull, 1.0),
        ("poly", [(31, water - 50), (31, water - 12), (55, water - 12)], sail, 1.0),
        ("poly", [(28, water - 44), (28, water - 12), (10, water - 12)], mix(sail, mood["accent"], 0.35), 1.0),
        ("poly", [(29.4, water - 52), (30.8, water - 52), (30.8, water - 9), (29.4, water - 9)], hull, 1.0),
        ("poly", [(31, water - 52), (39, water - 49), (31, water - 46)], mood["accent"], 1.0),
    ]
    return shapes, 62


def cloud_shape(mood: dict, length: float, top: float) -> tuple[list, int]:
    color = mood["cloud"]
    thick = length * 0.2
    shapes = [
        ("poly", rounded_rect(0, top + thick * 0.55, length, thick, thick / 2), color, 0.92),
        ("poly", rounded_rect(length * 0.2, top, length * 0.5, thick, thick / 2), color, 0.92),
    ]
    return shapes, int(length) + 2 + int(length) % 2


def balloon(mood: dict, colors: tuple[str, str], size: float, top: float) -> tuple[list, int]:
    """Воздушный шар: оболочка с полосами, стропы и корзина."""
    radius = size / 2
    cx, cy = radius + 2, top + radius

    def envelope(scale: float) -> list[tuple[float, float]]:
        upper = ellipse_points(cx, cy, radius * scale, radius, 28, PI, TAU)
        tip = (cx + radius * 0.32 * scale, cy + radius * 1.18), (cx - radius * 0.32 * scale, cy + radius * 1.18)
        return [*upper, (cx + radius * scale, cy + radius * 0.25), tip[0], tip[1],
                (cx - radius * scale, cy + radius * 0.25)]

    first, second = colors
    shapes = [
        ("poly", envelope(1.0), first, 1.0),
        ("poly", envelope(0.62), second, 1.0),
        ("poly", envelope(0.24), first, 1.0),
    ]
    basket_top = cy + radius * 1.42
    rope = mix(mood["near"], "#000000", 0.2)
    for side in (-1, 1):
        x = cx + side * radius * 0.26
        shapes.append(("poly", [(x - 0.5, cy + radius * 1.16), (x + 0.5, cy + radius * 1.16),
                                (cx + side * radius * 0.16 + 0.5, basket_top),
                                (cx + side * radius * 0.16 - 0.5, basket_top)], rope, 1.0))
    shapes.append(("poly", rounded_rect(cx - radius * 0.2, basket_top, radius * 0.4, radius * 0.3, 1.5),
                   mix("#8a5a35", mood["near"], 0.3), 1.0))
    return shapes, int(size) + 4 + int(size) % 2


def clip_harbour(rng: Rng) -> Clip:
    mood_key = rng.choice(("golden", "dusk", "dawn", "day"))
    mood = MOODS[mood_key]
    height = 368
    horizon = 208
    top, middle, low = mood["sky"]
    sea_top, sea_low = mood["sea"]
    sun_left = rng.chance(0.5)
    sun_x = (rng.randint(120, 200) if sun_left else rng.randint(440, 520))
    sun_y = horizon - rng.randint(30, 44)
    shapes: list = [
        ("grad", 0, horizon, [(0, top), (horizon * 0.62, middle), (horizon, low)]),
        ("grad", horizon, height, [(horizon, sea_top), (height, sea_low)]),
        ("disc", sun_x, sun_y, 52, mood["sun"], 0.1),
        ("disc", sun_x, sun_y, 34, mood["sun"], 0.18),
        ("disc", sun_x, sun_y, 21, mood["sun"], 1.0),
    ]
    # Берег - на стороне, противоположной солнцу; над горизонтом.
    land = [(-10.0, horizon + 0.0)]
    span = rng.randint(220, 300)
    start, end = (640 - span, 650) if sun_left else (-10, span)
    points = []
    for index in range(13):
        x = start + (end - start) * index / 12
        rise = dsin(PI * index / 12) * rng.uniform(10, 26) + 4
        points.append((x, horizon - rise))
    land = [(start, horizon), *points, (end, horizon)]
    shapes.append(("ridge", land, mix(mood["far"], low, 0.25), horizon))
    # Дорожка солнца на воде - короткие полосы под солнцем, ниже горизонта.
    glint = mix(mood["sun"], sea_top, 0.35)
    for index in range(9):
        y = horizon + 6 + index * 15 + rng.randint(-2, 2)
        half = 26 - index * 1.4 + rng.uniform(-3, 3)
        shapes.append(("poly", rounded_rect(sun_x - half, y, 2 * half, 3, 1.5), glint, 0.55))
    boat, boat_width = sailboat(mood, rng)
    # Лодка идёт по полосе 208-272 на стороне без солнечной дорожки.
    if sun_left:
        boat_x, boat_step = 600 - boat_width - 2 * rng.randint(0, 20), -2
    else:
        boat_x, boat_step = 2 * rng.randint(10, 30), 2
    cloud_a, width_a = cloud_shape(mood, rng.randint(120, 160), 22)
    cloud_b, width_b = cloud_shape(mood, rng.randint(80, 110), 70)
    sprites = [
        Sprite(boat, boat_width, (208, 272), boat_x, boat_step, 2),
        Sprite(cloud_a, width_a, (16, 64), 2 * rng.randint(20, 120), rng.choice((2, -2)), 4),
        Sprite(cloud_b, width_b, (64, 96), 2 * rng.randint(60, 200), rng.choice((2, -2)), 3),
    ]
    return Clip("harbour", CLIP_WIDTH, CLIP_HEIGHT, CLIP_FPS, CLIP_FRAMES, shapes, sprites)


def clip_balloons(rng: Rng) -> Clip:
    mood_key = rng.choice(("dawn", "golden", "day"))
    mood = MOODS[mood_key]
    height = 368
    horizon = 272
    top, middle, low = mood["sky"]
    shapes: list = [("grad", 0, horizon, [(0, top), (horizon * 0.6, middle), (horizon, low)])]
    sun_x = rng.choice((rng.randint(60, 120), rng.randint(520, 580)))
    shapes += [
        ("disc", sun_x, 52, 40, mood["sun"], 0.12),
        ("disc", sun_x, 52, 18, mood["sun"], 1.0),
    ]
    # Дальние холмы и поля полосами.
    hills = [(x, horizon - 10 - 8 * dsin(x / 97 + rng.uniform(0, 3)) - 5 * dsin(x / 41)) for x in range(-16, 660, 16)]
    shapes.append(("ridge", hills, mix(mood["far"], low, 0.2), horizon + 2))
    greens = ("#7a9a5a", "#5f8549", "#86a865", "#4f7340", "#6f9152")
    offset = rng.below(len(greens))
    y = horizon
    stripe = 0
    while y < height:
        tall = 10 + stripe * 6
        shapes.append(("rect", 0, y, 640, min(height, y + tall), mix(greens[(offset + stripe) % len(greens)],
                                                                      mood["near"], 0.18)))
        y += tall
        stripe += 1
    accents = (mood["accent"], "#e63946", "#f4a261", "#2a9d8f", "#e9c46a", "#457b9d")
    palette = rng.sample(accents, 3)
    big, big_width = balloon(mood, (palette[0], "#ffffff"), 52, 104)
    mid, mid_width = balloon(mood, (palette[1], mix(palette[2], "#ffffff", 0.4)), 34, 182)
    sun_far = sun_x < 320
    small, small_width = balloon(mood, (palette[2], "#ffffff"), 22, 16)
    sprites = [
        Sprite(big, big_width, (96, 176), 2 * rng.randint(40, 120), 2, 2),
        Sprite(mid, mid_width, (176, 240), 2 * rng.randint(150, 230), -2, 3),
        # Маленький шар летит в верхней полосе со стороны, где нет солнца.
        Sprite(small, small_width, (0, 64), 2 * (rng.randint(180, 230) if sun_far else rng.randint(30, 80)),
               2 if sun_far else -2, 4),
    ]
    sprites = [sprite for sprite in sprites if sprite.lane[1] <= horizon]
    return Clip("balloons", CLIP_WIDTH, CLIP_HEIGHT, CLIP_FPS, CLIP_FRAMES, shapes, sprites)


def clip_skyline(rng: Rng) -> Clip:
    mood = MOODS["night"] if rng.chance(0.6) else MOODS["dusk"]
    height = 368
    top, middle, low = mood["sky"]
    base = 256
    shapes: list = [("grad", 0, base, [(0, top), (150, middle), (base, low)])]
    moon_x = rng.randint(60, 580)
    shapes.append(("disc", moon_x, 92, 15, mood["sun"], 1.0))
    shapes.append(("disc", moon_x, 92, 30, mood["sun"], 0.1))
    # Звёзды только в строках 64-120: полосы облака (16-48) остаются чистыми.
    for _ in range(9):
        x = rng.randint(8, 632)
        if abs(x - moon_x) > 40:
            shapes.append(("disc", x, rng.randint(66, 118), 1.3, "#ffffff", 0.75))
    # Дома: прямоугольники с целыми координатами, окна - вертикальные полосы.
    x = -8
    while x < 640:
        width = 2 * rng.randint(14, 30)
        roof = 2 * rng.randint(64, 108)
        tone = mix(mood["near"], mood["far"], rng.uniform(0.0, 0.35))
        shapes.append(("rect", x, roof, x + width, base, tone))
        light = mix(mood["accent"], tone, rng.uniform(0.35, 0.6))
        for strip in range(x + 6, x + width - 6, 10):
            if rng.chance(0.55):
                shapes.append(("rect", strip, roof + 10, strip + 4, base - 8, light))
        x += width + 2 * rng.randint(0, 3)
    wall = mix(mood["near"], "#000000", 0.35)
    shapes.append(("rect", 0, base, 640, 288, wall))
    water_top, water_low = mood["sea"]
    shapes.append(("grad", 288, height, [(288, water_top), (height, water_low)]))
    train_body = mix(mood["far"], "#ffffff", 0.35)
    window = mix(mood["accent"], "#ffffff", 0.3)
    train = [("poly", rounded_rect(0, 262, 132, 20, 5), train_body, 1.0)]
    for index in range(7):
        train.append(("poly", rounded_rect(8 + index * 17, 266, 11, 7, 1.5), window, 1.0))
    train.append(("poly", rounded_rect(126, 272, 6, 4, 1), "#fff3c4", 1.0))
    boat_hull = mix(mood["near"], "#000000", 0.4)
    boat = [
        ("poly", [(0, 318), (54, 318), (46, 328), (8, 328)], boat_hull, 1.0),
        ("poly", rounded_rect(14, 308, 26, 10, 2), mix(mood["far"], "#ffffff", 0.2), 1.0),
        ("poly", rounded_rect(18, 311, 5, 4, 1), window, 1.0),
        ("poly", rounded_rect(28, 311, 5, 4, 1), window, 1.0),
    ]
    cloud, cloud_width = cloud_shape(mood, rng.randint(110, 150), 18)
    sprites = [
        Sprite(train, 134, (256, 288), 2 * rng.randint(0, 60), 2, 1),
        Sprite(boat, 56, (304, 336), 2 * rng.randint(150, 260), rng.choice((2, -2)), 2),
        Sprite(cloud, cloud_width, (16, 48), 2 * rng.randint(20, 200), rng.choice((2, -2)), 4),
    ]
    return Clip("skyline", CLIP_WIDTH, CLIP_HEIGHT, CLIP_FPS, CLIP_FRAMES, shapes, sprites)


CLIP_BUILDERS = {"harbour": clip_harbour, "balloons": clip_balloons, "skyline": clip_skyline}


def clip_poster(clip: Clip, title: str) -> bytes:
    """Обложка ролика - его первый кадр в SVG."""
    elements = svg_shapes(clip.background, clip.width, "p")
    for number, sprite in enumerate(clip.sprites):
        elements += svg_shapes(sprite.shapes, clip.width, f"s{number}_", sprite.at(0), 0)
    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {clip.width} {clip.height}" width="{clip.width}" '
        f'height="{clip.height}" role="img" aria-label="{esc(title)}">',
        f"<title>{esc(title)}</title>",
        *elements,
        "</svg>",
    ]
    return ("\n".join(lines) + "\n").encode("utf-8")


# --- содержание ---------------------------------------------------------------

# Корни вымышленных названий: латиница, ни одно не копирует реальную компанию.
BRAND_ROOTS = (
    "Velmara", "Orvanta", "Marelune", "Solenne", "Calvera", "Norvale", "Estrelle", "Quillon",
    "Azurel", "Meridea", "Ventara", "Orilan", "Teralen", "Adrion", "Lumiera", "Zephyra",
    "Pharia", "Veltora", "Calenda", "Ilvane",
)
BRAND_SUFFIXES = ("Cloud", "Media", "Vault", "Library", "Studio")

# Контакты вымышлены. Английская версия: британские города, выдуманные улицы и
# номера из блоков, которые Ofcom отвёл для кино и телевидения (никому не
# принадлежат). У российских номеров такого блока нет (8-800-555 - обычные
# занятые номера), поэтому в русской версии телефона нет, а вместо адреса -
# только город: настоящий дом настоящей улицы сайт не называет.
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

# Участники демонстрационного пространства: только имя и инициал, ни одного
# настоящего человека.
PEOPLE = {
    "en": ("Mira H.", "Theo L.", "Ana S.", "Jonas K.", "Priya N.", "Sam R.", "Elena V.", "Noah B.", "Isla M.",
           "Owen T."),
    "ru": ("Мира Х.", "Тимур Л.", "Анна С.", "Илья К.", "Полина Н.", "Семён Р.", "Елена В.", "Никита Б.",
           "Ирина М.", "Олег Т."),
}

# Сюжет иллюстрации -> название снимка (en, ru) и имя файла.
PHOTO_TITLES = {
    "coast": ("Cliffs above the bay", "Скалы над заливом", "cliffs-above-the-bay"),
    "islands": ("Island chain from the ferry", "Острова с парома", "island-chain"),
    "karst": ("Karst river bend", "Излучина карстовой реки", "karst-river"),
    "mountains": ("Alpine ridge", "Альпийский хребет", "alpine-ridge"),
    "volcano": ("Volcano trail", "Тропа к вулкану", "volcano-trail"),
    "city": ("Old town rooftops", "Крыши старого города", "old-town-rooftops"),
    "desert": ("Dune field", "Поле дюн", "dune-field"),
    "pyramids": ("Desert monuments", "Памятники в пустыне", "desert-monuments"),
    "savanna": ("Acacias on the savanna", "Акации в саванне", "savanna-acacias"),
    "north": ("Aurora over the fjord", "Сияние над фьордом", "aurora-fjord"),
    "forest": ("Pine forest trail", "Тропа в сосновом лесу", "pine-forest"),
    "balloons": ("Balloon festival", "Фестиваль воздушных шаров", "balloon-festival"),
}
MOOD_WORDS = {
    "day": ("midday", "полдень"), "golden": ("golden hour", "золотой час"), "dawn": ("dawn", "рассвет"),
    "dusk": ("dusk", "сумерки"), "tropic": ("midday", "полдень"), "desert": ("afternoon", "день"),
    "night": ("night", "ночь"), "mist": ("morning mist", "утренний туман"),
}
CLIP_TITLES = {
    "harbour": ("Harbour timelapse", "Гавань, таймлапс", "harbour-timelapse"),
    "balloons": ("Balloon drift", "Полёт шаров", "balloon-drift"),
    "skyline": ("City at night, loop", "Ночной город, петля", "city-night-loop"),
}
SOUND_TITLES = {
    "logo": ("Sound logo", "Звуковой логотип", "sound-logo"),
    "chime": ("Notification chime", "Сигнал уведомления", "notification-chime"),
    "intro": ("Podcast intro", "Заставка подкаста", "podcast-intro"),
}
DOC_TITLES = {
    "guidelines": ("Brand guidelines", "Брендбук", "brand-guidelines"),
    "schedule": ("Shoot schedule", "План съёмок", "shoot-schedule"),
    "storyboard": ("Storyboard", "Раскадровка", "storyboard"),
    "notes": ("Episode notes", "Заметки к выпуску", "episode-notes"),
    "checklist": ("Delivery checklist", "Чек-лист сдачи", "delivery-checklist"),
}
TAGS = {
    "photo": (("landscape", "пейзаж"), ("travel", "путешествия"), ("print", "печать"), ("web", "сайт")),
    "video": (("social", "соцсети"), ("loop", "петля"), ("web", "сайт")),
    "audio": (("podcast", "подкаст"), ("brand", "бренд"), ("ui", "интерфейс")),
    "doc": (("brief", "бриф"), ("brand", "бренд"), ("production", "производство")),
}

# Коллекции: (ключ, en, ru, описание en, описание ru, какие файлы в неё идут).
COLLECTIONS = (
    ("spring", "Spring campaign", "Весенняя кампания",
     "Hero images, a short loop and the storyboard for the spring launch.",
     "Главные кадры, короткий ролик и раскадровка весеннего запуска.", ("photo", "video", "storyboard")),
    ("podcast", "Podcast, season 2", "Подкаст, второй сезон",
     "Intro music, episode notes and the sounds used in the app.",
     "Музыка заставки, заметки к выпускам и звуки приложения.", ("intro", "chime", "notes")),
    ("brand", "Brand kit", "Фирменный стиль",
     "Guidelines, the sound logo and approved imagery in one place.",
     "Брендбук, звуковой логотип и утверждённые изображения.", ("guidelines", "logo", "photo")),
    ("travel", "Travel series", "Серия о путешествиях",
     "Landscapes selected for the autumn travel feature.",
     "Пейзажи, отобранные для осеннего материала о путешествиях.", ("photo",)),
    ("site", "Website refresh", "Обновление сайта",
     "Imagery, the night loop and the delivery checklist for the new website.",
     "Изображения, ночной ролик и чек-лист сдачи для нового сайта.", ("photo", "video", "checklist", "schedule")),
)

TEXT = {
    "en": {
        "months": ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"),
        "months_long": ("January", "February", "March", "April", "May", "June", "July", "August", "September",
                        "October", "November", "December"),
        "eyebrows": ("Media storage for creative teams", "One home for every file you make",
                     "Store, preview and share your media"),
        "heroes": (
            ("Every photo, clip, track and document in one calm library",
             "{brand} keeps your media organised, previews it instantly in the browser and shares exactly what "
             "you choose, with links that expire when you say so."),
            ("Your media library, finally in order",
             "Upload once, find anything in seconds and share work in progress without sending a single "
             "attachment."),
            ("Store it. Find it. Share it.",
             "A focused workspace for photos, video, audio and documents, with fast previews, collections and "
             "private links."),
        ),
        "skip": "Skip to content",
        "menu": "Menu",
        "nav_main": "Main navigation",
        "nav_mobile": "Mobile navigation",
        "nav_product": "Product",
        "nav_workspace": "Workspace",
        "nav_help": "Help",
        "nav_about": "About",
        "nav_contact": "Contact",
        "nav_signin": "Sign in",
        "cta_open": "Open the demo workspace",
        "cta_open_short": "Open workspace",
        "cta_how": "See how it works",
        "hero_note": "The demo runs in your browser with sample files. No account needed.",
        "formats_title": "Built for the formats you already use",
        "formats": ("JPEG", "PNG", "HEIC", "SVG", "MP4", "MOV", "WebM", "MP3", "WAV", "FLAC", "PDF", "TXT"),
        "types_eyebrow": "Four libraries, one place",
        "types_title": "Made for every kind of media",
        "types_lead": "Each format gets the view it deserves: a grid for photos, a player for video and audio, "
                      "readable pages for documents.",
        "type_photo": "Photos", "type_video": "Video", "type_audio": "Audio", "type_doc": "Documents",
        "type_photo_one": "Photo", "type_video_one": "Video", "type_audio_one": "Audio", "type_doc_one": "Document",
        "type_photo_text": "Full-resolution originals with fast thumbnails, image details and a distraction-free "
                           "viewer.",
        "type_video_text": "Play clips straight from the library: scrub, pause and share a link without "
                           "downloading the file.",
        "type_audio_text": "Waveforms at a glance, instant playback and tidy details for podcasts, voice-overs "
                           "and sound design.",
        "type_doc_text": "Read PDFs and text files in the browser and keep briefs, scripts and guidelines next to "
                         "the work.",
        "type_browse": "Browse",
        "features": (
            ("Search", "Find anything in seconds",
             "Search by name, format, tag or collection, then narrow down by type and sort by date, name or "
             "size. Switch between a visual grid and a compact list whenever it suits the task.",
             ("Instant search as you type", "Filters for type and starred files", "Grid and list views")),
            ("Preview", "Open files without downloading them",
             "Photos open full screen, video and audio play right in the library, and documents show their "
             "pages, so reviewing work takes seconds.",
             ("Video and audio playback", "Document page previews", "Keyboard navigation between files")),
            ("Share", "Share on your terms",
             "Send a link instead of an attachment. Decide whether people can view, comment or download, add an "
             "expiry date or a password, and switch access off at any time.",
             ("View, comment or download access", "Expiry dates and passwords", "Revoke a link in one click")),
            ("Collections", "Keep every project together",
             "Group files into collections for campaigns, episodes or clients. A file stays in your library "
             "and can appear in as many collections as you need.",
             ("No duplicate copies", "Shared collections for teams", "Covers built from your own files")),
        ),
        "steps_eyebrow": "How it works",
        "steps_title": "From upload to share in three steps",
        "steps": (
            ("Upload", "Drag files or whole folders into the library. Large uploads resume on their own if the "
                       "connection drops."),
            ("Organise", "Add files to collections, star the ones you need often and let search do the rest."),
            ("Share", "Create a private link with the right access and send it to clients or teammates."),
        ),
        "privacy_eyebrow": "Privacy",
        "privacy_title": "Private by default",
        "privacy_lead": "Your files belong to you. Nothing in {brand} is public unless you make it so.",
        "privacy_points": (
            ("Encrypted in transit and at rest", "Every connection uses TLS, and stored files are encrypted."),
            ("No ads, no tracking", "We don't sell data or run advertising, and this website loads no "
                                    "third-party scripts."),
            ("You control access", "Links can expire, require a password or be switched off instantly."),
            ("Take your files with you", "Download everything you store at any time, in its original format."),
        ),
        "plans_eyebrow": "Plans",
        "plans_title": "Simple plans that grow with you",
        "plans_lead": "Start free and upgrade when your library does.",
        "plans": (
            ("Free", "£0", "", "For personal projects", ("5 GB of storage", "Previews for every media type",
                                                       "Share links with expiry dates")),
            ("Plus", "£6", "per month", "For freelancers", ("1 TB of storage", "Password-protected links",
                                                          "30 days of version history")),
            ("Team", "£12", "per user, per month", "For studios and teams",
             ("3 TB of pooled storage per user", "Shared collections and roles", "Priority support")),
        ),
        "plan_popular": "Most popular",
        "plan_try": "Try the demo",
        "plan_talk": "Talk to us",
        "faq_teaser_title": "Questions, answered",
        "faq_teaser_more": "Visit the help centre",
        "band_title": "See it with real files",
        "band_text": "The demo workspace is filled with sample photos, video, audio and documents. Open it and "
                     "try search, previews and sharing.",
        "footer_blurb": "Media storage for creative teams: photos, video, audio and documents in one private "
                        "library.",
        "footer_product": "Product",
        "footer_company": "Company",
        "footer_contact": "Contact",
        "footer_rights": "All rights reserved.",
        "footer_note": "Prices shown are indicative and do not constitute an offer.",
        "home": "Home",
        # рабочее пространство
        "app_name": "Demo workspace",
        "app_nav": "Workspace navigation",
        "app_overview": "Overview",
        "app_library": "Library",
        "app_all": "All files",
        "app_collections": "Collections",
        "app_shared": "Shared",
        "app_starred": "Starred",
        "app_back": "Back to website",
        "app_open_menu": "Open navigation",
        "app_close_menu": "Close navigation",
        "upload": "Upload",
        "search_label": "Search files",
        "search_placeholder": "Search files, formats and collections",
        "search_go": "Search",
        "demo_note": "Demo workspace with sample files. Anything you add stays in this browser tab and is never "
                     "uploaded.",
        "storage_title": "Library contents",
        "storage_total": "{n}, {size}",
        "account": "Demo account",
        "account_menu": "Account",
        "account_note": "Accounts aren't available in the demo.",
        "account_signin": "Sign in",
        "sort_label": "Sort by",
        "sorts": (("date-desc", "Last modified"), ("date-asc", "Oldest first"), ("name-asc", "Name A–Z"),
                  ("name-desc", "Name Z–A"), ("size-desc", "Largest first"), ("size-asc", "Smallest first"),
                  ("kind", "Type")),
        "view_label": "View",
        "view_grid": "Grid view",
        "view_list": "List view",
        "filter_label": "Filter by type",
        "filter_all": "All",
        "filter_starred": "Starred only",
        "count_forms": ("file", "files", "files"),
        "count_shown": "Showing",
        "empty_title": "No files match",
        "empty_text": "Try a different word or clear the filters.",
        "empty_clear": "Clear filters",
        "col_name": "Name",
        "col_type": "Type",
        "col_size": "Size",
        "col_modified": "Modified",
        "col_owner": "Owner",
        "star": "Add to starred",
        "unstar": "Remove from starred",
        "download": "Download",
        "details": "Details",
        "details_close": "Close details",
        "details_open": "Show details",
        "preview_open": "Open preview",
        "share": "Share",
        "file_page": "Open file page",
        "meta_type": "Type",
        "meta_format": "Format",
        "meta_size": "Size",
        "meta_dimensions": "Dimensions",
        "meta_duration": "Duration",
        "meta_pages": "Pages",
        "meta_lines": "Lines",
        "meta_rate": "Sample rate",
        "meta_frames": "Frame rate",
        "meta_modified": "Modified",
        "meta_owner": "Owner",
        "meta_collection": "Collection",
        "meta_tags": "Tags",
        "meta_bytes": "{n} bytes",
        "you": "You",
        "preview_title": "Preview",
        "preview_prev": "Previous file",
        "preview_next": "Next file",
        "preview_close": "Close preview",
        "preview_loading": "Loading preview…",
        "preview_error": "This file can't be played in your browser. Download it to open it in another app.",
        "preview_none": "There's no preview for this file type.",
        "page_of": "Page 1 of {n}",
        "share_title": "Share file",
        "share_link": "Link to this file",
        "share_copy": "Copy link",
        "share_copied": "Link copied",
        "share_copy_failed": "Copying isn't available here. Select the link and copy it.",
        "share_access": "General access",
        "share_anyone": "Anyone with the link can view",
        "share_invited": "Only people you invite",
        "share_download": "Allow downloads",
        "share_expiry": "Link expires",
        "share_password": "Require a password",
        "share_note": "Invitations, expiry dates and passwords need a signed-in account, so they're switched off "
                      "in the demo. The copied link opens this file's page.",
        "share_title_collection": "Share collection",
        "share_link_collection": "Link to this collection",
        "share_note_collection": "Invitations, expiry dates and passwords need a signed-in account, so they're "
                                 "switched off in the demo. The copied link opens this collection's page.",
        "upload_no_preview": "Added. There's no preview for this file type in the demo.",
        "local_gone": "This file is no longer loaded. Add it again to preview it.",
        "share_done": "Done",
        "upload_title": "Add files",
        "upload_demo": "Demo mode: nothing is uploaded. Your browser reads the files to show previews and forgets "
                       "them when you leave the page.",
        "upload_drop": "Drop photos, videos, audio or documents here",
        "upload_or": "or",
        "upload_choose": "Choose files",
        "upload_limits": "Up to 20 files at a time, 2 GB each.",
        "upload_waiting": "Waiting",
        "upload_reading": "Reading file…",
        "upload_preparing": "Preparing preview…",
        "upload_ready": "Ready to preview on this device",
        "upload_unsupported": "This file type can't be previewed in the demo",
        "upload_too_big": "Files over 2 GB aren't supported",
        "upload_broken": "Your browser couldn't open this file",
        "upload_too_many": "Only the first 20 files were added.",
        "upload_done": "Close",
        "upload_show": "Show in library",
        "upload_toast": "Files are ready to preview on this device",
        "upload_toast_here": "Files are ready to preview from the upload window",
        "local_title": "On this device",
        "local_note": "Not uploaded. Cleared when you leave or reload this page.",
        "local_remove": "Remove",
        "local_badge": "Local",
        "toast_starred": "Added to starred until you leave this page.",
        "toast_unstarred": "Removed from starred",
        "toast_close": "Dismiss",
        "overview_title": "Overview",
        "overview_lead": "Here's what's in your demo workspace. Everything below is a real sample file you can "
                         "open, play and download.",
        "overview_recent": "Recent files",
        "overview_all": "View all files",
        "overview_collections": "Collections",
        "overview_all_collections": "All collections",
        "overview_activity": "Recent activity",
        "overview_actions": "Quick actions",
        "action_upload": "Add files",
        "action_upload_text": "Preview your own files locally",
        "action_search": "Search the library",
        "action_search_text": "Names, formats, tags and collections",
        "action_share": "Shared files",
        "action_share_text": "Links you created and files sent to you",
        "activity_added": "{who} added “{file}”",
        "activity_shared": "{who} shared “{file}” with you",
        "activity_collection": "{who} updated the collection “{name}”",
        "activity_starred": "You starred “{file}”",
        "library_lead": "Every file in the workspace. Search, filter by type, sort and open a file to preview it.",
        "library_lead_kind": "{kind} in the workspace. Select a file to see its details or open a preview.",
        "collections_title": "Collections",
        "collections_lead": "Projects, campaigns and series, each with the files that belong to it.",
        "collection_meta": "{n} · updated {date}",
        "collection_members": "Members",
        "collection_share": "Share collection",
        "collection_label": "Collection",
        "shared_title": "Shared",
        "shared_lead": "Files other people shared with you and links you've created.",
        "shared_with": "Shared with you",
        "shared_by": "Shared by you",
        "shared_from": "From",
        "shared_to": "With",
        "shared_access": "Access",
        "shared_date": "Shared",
        "shared_expires": "Expires",
        "access_view": "Can view",
        "access_comment": "Can comment",
        "access_edit": "Can edit",
        "access_link": "Anyone with the link",
        "no_expiry": "Never",
        "file_more": "More in this collection",
        "file_back": "Back to library",
        # справка
        "help_title": "Help centre",
        "help_lead": "Answers to common questions about storing, previewing and sharing files.",
        "help_search": "Search help",
        "help_search_placeholder": "Type a question, for example “share link”",
        "help_empty": "No answers match your search.",
        "help_contact_title": "Still need help?",
        "help_contact_text": "Our support team answers on working days, usually within a few hours.",
        "help_contact_button": "Contact support",
        "help_shortcuts": "Keyboard shortcuts",
        "shortcuts": (("/", "Focus the search box"), ("Esc", "Close a preview, dialog or details"),
                      ("← →", "Previous or next file in a preview")),
        "help_topics": "Topics",
        "faq": (
            ("Getting started", (
                ("What is {brand}?",
                 "{brand} is an online library for your photos, videos, audio and documents. You upload files "
                 "once, then search, preview, organise and share them from any modern browser."),
                ("Do I need an account to try it?",
                 "No. The demo workspace on this site is filled with sample files and runs entirely in your "
                 "browser, so you can try search, previews and sharing without signing up."),
                ("Which browsers are supported?",
                 "Current versions of Chrome, Edge, Firefox and Safari on desktop and mobile. Video and audio "
                 "previews use the formats your browser can play."),
            )),
            ("Uploading and formats", (
                ("Which file types can I store?",
                 "Any file can be stored. Previews are available for common images (JPEG, PNG, GIF, WebP, SVG), "
                 "video (MP4, WebM), audio (MP3, AAC, WAV, FLAC, Ogg) and documents (PDF and plain text)."),
                ("Is there a file size limit?",
                 "Single files can be up to 2 GB when added in the browser. Uploads are sent in parts, so an "
                 "interrupted upload continues where it stopped."),
                ("What happens to files I add in the demo?",
                 "Nothing leaves your device. The demo reads the files locally to show a preview and forgets "
                 "them as soon as you close or reload the page."),
            )),
            ("Previews and playback", (
                ("Why won't a video play?",
                 "Your browser plays the video itself, so it has to support the format. MP4 with H.264 works "
                 "almost everywhere; if a file doesn't play, download it and open it in a desktop player."),
                ("Can I move between files in the preview?",
                 "Yes. Use the arrow buttons or the ← and → keys to go to the previous or next file, and press "
                 "Esc to close the preview."),
            )),
            ("Sharing and access", (
                ("How do share links work?",
                 "Every file and collection can have a private link. You choose whether people can view, comment "
                 "or download, and you can switch the link off at any time."),
                ("Can a link expire?",
                 "Yes. Set an expiry date when you create the link or later; after that date the link stops "
                 "working automatically."),
                ("Can I see when a link was used?",
                 "Team plans show when a link was last opened and how many times, without tracking anyone "
                 "across other websites."),
            )),
            ("Collections and organising", (
                ("What is a collection?",
                 "A collection groups files for a project, campaign or client. Adding a file to a collection "
                 "doesn't copy it, so it never takes up extra space."),
                ("What does starring do?",
                 "Starred files are one click away under Starred. In the demo, stars are kept only until you "
                 "leave the page."),
            )),
            ("Account and security", (
                ("How are my files protected?",
                 "Connections are encrypted with TLS and stored files are encrypted at rest. Only the people you "
                 "share with can open your files."),
                ("How do I delete my data?",
                 "Delete files and collections at any time. When an account is closed, its files are erased "
                 "from our storage within 30 days."),
            )),
        ),
        # о компании, контакты, вход
        "about_title": "About {brand}",
        "about_lead": "We build calm software for people who make things.",
        "about_story": (
            "{brand} began in {year} as a small tool for a design studio that was tired of hunting for the right "
            "version of a file. It grew into a library for every kind of media, with previews that open "
            "instantly and links that respect privacy.",
            "We are an independent team. We don't run ads and we don't sell data: customers pay for the service, "
            "and that keeps our priorities simple.",
        ),
        "about_principles": "What we believe",
        "principles": (
            ("Calm by design", "Clear screens, few notifications and nothing that competes with your work."),
            ("Open formats", "Your files stay in their original formats, and you can export everything."),
            ("Privacy first", "No tracking scripts, private links by default and access you can revoke."),
            ("Built to last", "Careful engineering, tested restores and storage we would trust ourselves."),
        ),
        "about_offices": "Where to find us",
        "about_cta": "Have a question for the team?",
        "contact_title": "Contact us",
        "contact_lead": "Questions about plans, a team trial or something in the library? We usually reply "
                        "within one working day.",
        "contact_office": "Office",
        "contact_phone": "Phone",
        "contact_email": "Email",
        "contact_hours": "Support hours",
        "contact_hours_value": "Monday to Friday, 9:00–18:00",
        "contact_map": "Map of the office location",
        "contact_form_title": "Send us a message",
        "form_name": "Your name",
        "form_email": "Email",
        "form_company": "Company or team",
        "form_message": "Message",
        "form_password": "Password",
        "form_required": "Please fill in this field.",
        "form_bad_email": "Please enter a valid email address.",
        "form_check": "Please check the highlighted fields.",
        "form_contact_submit": "Send message",
        "form_sent": "Thanks for writing. This demo form doesn't send messages, so please email us at {email} "
                     "instead.",
        "contact_demo_note": "This form is part of the demo and doesn't send anything. To reach us, write to {email}.",
        "signin_title": "Sign in",
        "signin_lead": "Welcome back. Sign in to open your library.",
        "signin_demo_note": "This is a demo site: accounts aren't available here.",
        "signin_submit": "Sign in",
        "signin_note": "Accounts aren't available in this demo, so sign-in is switched off. You can explore the "
                       "demo workspace without an account.",
        "signin_demo": "Explore the demo workspace",
        "signin_side_title": "Your media, ready wherever you are",
        "signin_side_text": "Photos, video, audio and documents with instant previews and private sharing.",
        "privacy_page": "Privacy policy",
        "terms_page": "Terms of use",
        "legal_updated": "Last updated",
        "privacy": (
            ("Who we are", "{brand} provides online storage, previews and sharing for media files. This policy "
                           "explains what information we process and why. Questions can be sent to {email}."),
            ("This website", "The website and demo workspace run in your browser. Forms on this site don't send "
                             "what you type to our servers, and files added in the demo are never uploaded."),
            ("Files you store", "Files in an account are processed only to store them, create previews and share "
                                "them as you instruct. We don't look at your files and never use them for "
                                "advertising."),
            ("Cookies and analytics", "This website sets no cookies and loads no analytics or advertising "
                                      "scripts."),
            ("Retention", "Files are kept while your account is open. After an account is closed they are erased "
                          "within 30 days, and backups are overwritten within 90 days."),
            ("Your rights", "You can request a copy of your personal data, correct it or ask us to erase it by "
                            "writing to {email}."),
        ),
        "terms": (
            ("Using the service", "By using {brand} you agree to these terms. The demo workspace is provided for "
                                  "evaluation and contains sample files only."),
            ("Your content", "You keep all rights to the files you store. You give us permission only to store, "
                             "process and display them so the service can work for you."),
            ("Acceptable use", "Don't use the service to store or share unlawful content, to harm others or to "
                               "interfere with the service."),
            ("Availability", "We work to keep the service available but can't promise it will be free of "
                             "interruptions. Planned maintenance is announced in advance."),
            ("Changes", "We may update these terms. Significant changes are announced at least 30 days before "
                        "they take effect."),
            ("Contact", "Questions about these terms can be sent to {email}."),
        ),
        "missing_title": "Page not found",
        "missing_text": "The page may have moved, or the link may be incomplete.",
        "missing_home": "Go to the home page",
        "missing_app": "Open the workspace",
        "description_home": "{brand} is a private media library for photos, video, audio and documents with "
                            "instant previews, collections and secure sharing.",
        "description_overview": "Overview of the {brand} demo workspace: recent files, collections and activity.",
        "description_library": "All files in the {brand} demo workspace with search, filters, sorting and "
                               "previews.",
        "description_kind": "{kind} in the {brand} demo workspace: preview, play and download sample files.",
        "description_collections": "Collections in the {brand} demo workspace group files by project.",
        "description_collection": "{name}: {blurb}",
        "description_shared": "Files shared with you and links you created in the {brand} demo workspace.",
        "description_file": "{title}: {kind}, {format}, {size}. Preview and download it in the {brand} demo "
                            "workspace.",
        "description_help": "Help centre for {brand}: uploading, previews, sharing, collections and security.",
        "description_about": "About {brand}: an independent team building calm software for media files.",
        "description_contact": "Contact the {brand} team about plans, team trials and support.",
        "description_signin": "Sign in to {brand}.",
        "og_alt": "{brand}: media storage for photos, video, audio and documents",
        "duration_seconds": "{n} s",
        "pages_forms": ("page", "pages", "pages"),
        "lines_forms": ("line", "lines", "lines"),
        "items_forms": ("file", "files", "files"),
        "size_units": ("bytes", "KB", "MB", "GB"),
    },
    "ru": {
        "months": ("янв", "фев", "мар", "апр", "мая", "июн", "июл", "авг", "сен", "окт", "ноя", "дек"),
        "months_long": ("января", "февраля", "марта", "апреля", "мая", "июня", "июля", "августа", "сентября",
                        "октября", "ноября", "декабря"),
        "eyebrows": ("Хранилище медиафайлов для творческих команд", "Один дом для всех ваших файлов",
                     "Храните, смотрите и делитесь медиа"),
        "heroes": (
            ("Фото, видео, музыка и документы в одной спокойной медиатеке",
             "{brand} держит медиафайлы в порядке, мгновенно показывает их в браузере и делится ровно тем, что "
             "вы выбрали, по ссылкам с вашим сроком действия."),
            ("Ваша медиатека наконец-то в порядке",
             "Загрузите один раз, находите что угодно за секунды и делитесь рабочими материалами без "
             "единого вложения."),
            ("Храните. Находите. Делитесь.",
             "Рабочее пространство для фото, видео, аудио и документов: быстрый просмотр, коллекции и "
             "закрытые ссылки."),
        ),
        "skip": "Перейти к содержанию",
        "menu": "Меню",
        "nav_main": "Основная навигация",
        "nav_mobile": "Мобильная навигация",
        "nav_product": "Возможности",
        "nav_workspace": "Рабочая панель",
        "nav_help": "Справка",
        "nav_about": "О сервисе",
        "nav_contact": "Контакты",
        "nav_signin": "Войти",
        "cta_open": "Открыть демо-пространство",
        "cta_open_short": "Открыть панель",
        "cta_how": "Как это работает",
        "hero_note": "Демо работает в браузере с образцами файлов. Регистрация не нужна.",
        "formats_title": "Работает с привычными форматами",
        "formats": ("JPEG", "PNG", "HEIC", "SVG", "MP4", "MOV", "WebM", "MP3", "WAV", "FLAC", "PDF", "TXT"),
        "types_eyebrow": "Четыре медиатеки в одной",
        "types_title": "Для любых медиафайлов",
        "types_lead": "Каждому формату свой вид: сетка для фото, плеер для видео и аудио, читаемые страницы для "
                      "документов.",
        "type_photo": "Фото", "type_video": "Видео", "type_audio": "Аудио", "type_doc": "Документы",
        "type_photo_one": "Фото", "type_video_one": "Видео", "type_audio_one": "Аудио",
        "type_doc_one": "Документ",
        "type_photo_text": "Оригиналы в полном разрешении, быстрые миниатюры, сведения о снимке и просмотр без "
                           "лишнего.",
        "type_video_text": "Смотрите ролики прямо в медиатеке: перематывайте, ставьте на паузу и делитесь "
                           "ссылкой без скачивания.",
        "type_audio_text": "Волна звука с первого взгляда, мгновенное воспроизведение и аккуратные сведения для "
                           "подкастов и звукового дизайна.",
        "type_doc_text": "Читайте PDF и текстовые файлы в браузере и держите брифы, сценарии и брендбуки рядом "
                         "с работой.",
        "type_browse": "Открыть",
        "features": (
            ("Поиск", "Находите что угодно за секунды",
             "Ищите по имени, формату, метке или коллекции, сужайте выдачу по типу и сортируйте по дате, имени "
             "или размеру. Сетка для обзора, список для работы.",
             ("Поиск прямо при вводе", "Фильтры по типу и избранному", "Сетка и список")),
            ("Просмотр", "Открывайте файлы без скачивания",
             "Фото открываются на весь экран, видео и аудио играют прямо в медиатеке, а у документов видны "
             "страницы: проверка работы занимает секунды.",
             ("Воспроизведение видео и аудио", "Страницы документов", "Переход между файлами с клавиатуры")),
            ("Доступ", "Делитесь на своих условиях",
             "Отправляйте ссылку вместо вложения. Решайте, можно ли смотреть, комментировать или скачивать, "
             "задавайте срок действия или пароль и закрывайте доступ в любой момент.",
             ("Просмотр, комментарии или скачивание", "Срок действия и пароль", "Отзыв ссылки в один клик")),
            ("Коллекции", "Каждый проект в одном месте",
             "Собирайте файлы в коллекции по кампаниям, выпускам или клиентам. Файл остаётся в медиатеке и "
             "может быть в любом числе коллекций.",
             ("Без копий файлов", "Общие коллекции для команды", "Обложки из ваших же файлов")),
        ),
        "steps_eyebrow": "Как это работает",
        "steps_title": "От загрузки до ссылки за три шага",
        "steps": (
            ("Загрузите", "Перетащите файлы или целые папки в медиатеку. Большая загрузка сама продолжится, "
                          "если связь прервётся."),
            ("Упорядочьте", "Добавляйте файлы в коллекции, отмечайте нужные звёздочкой, остальное найдёт "
                            "поиск."),
            ("Поделитесь", "Создайте закрытую ссылку с нужным доступом и отправьте её клиенту или коллеге."),
        ),
        "privacy_eyebrow": "Приватность",
        "privacy_title": "Закрыто по умолчанию",
        "privacy_lead": "Ваши файлы принадлежат вам. В {brand} ничего не становится общедоступным без вашего "
                        "решения.",
        "privacy_points": (
            ("Шифрование при передаче и хранении", "Все соединения идут по TLS, файлы хранятся "
                                                   "зашифрованными."),
            ("Без рекламы и слежки", "Мы не продаём данные и не показываем рекламу, а этот сайт не загружает "
                                     "сторонних скриптов."),
            ("Доступ под вашим контролем", "Ссылка может истечь, требовать пароль или отключиться мгновенно."),
            ("Файлы всегда ваши", "Скачать всё сохранённое можно в любой момент, в исходном формате."),
        ),
        "plans_eyebrow": "Тарифы",
        "plans_title": "Простые тарифы, которые растут вместе с вами",
        "plans_lead": "Начните бесплатно и переходите на другой тариф, когда медиатека вырастет.",
        "plans": (
            ("Бесплатный", "0 ₽", "", "Для личных проектов", ("5 ГБ хранилища", "Просмотр всех типов файлов",
                                                            "Ссылки со сроком действия")),
            ("Плюс", "490 ₽", "в месяц", "Для фрилансеров", ("1 ТБ хранилища", "Ссылки с паролем",
                                                            "История версий за 30 дней")),
            ("Команда", "990 ₽", "за пользователя в месяц", "Для студий и команд",
             ("3 ТБ общего хранилища на пользователя", "Общие коллекции и роли", "Приоритетная поддержка")),
        ),
        "plan_popular": "Выбирают чаще",
        "plan_try": "Попробовать демо",
        "plan_talk": "Написать нам",
        "faq_teaser_title": "Ответы на вопросы",
        "faq_teaser_more": "Перейти в справку",
        "band_title": "Посмотрите на настоящих файлах",
        "band_text": "В демо-пространстве лежат образцы фото, видео, аудио и документов. Откройте его и "
                     "попробуйте поиск, просмотр и ссылки.",
        "footer_blurb": "Хранилище медиафайлов для творческих команд: фото, видео, аудио и документы в одной "
                        "закрытой медиатеке.",
        "footer_product": "Сервис",
        "footer_company": "Компания",
        "footer_contact": "Контакты",
        "footer_rights": "Все права защищены.",
        "footer_note": "Цены на сайте ориентировочные и не являются офертой.",
        "home": "Главная",
        "app_name": "Демо-пространство",
        "app_nav": "Навигация рабочей панели",
        "app_overview": "Обзор",
        "app_library": "Медиатека",
        "app_all": "Все файлы",
        "app_collections": "Коллекции",
        "app_shared": "Общий доступ",
        "app_starred": "Избранное",
        "app_back": "Вернуться на сайт",
        "app_open_menu": "Открыть навигацию",
        "app_close_menu": "Закрыть навигацию",
        "upload": "Загрузить",
        "search_label": "Поиск файлов",
        "search_placeholder": "Поиск по файлам, форматам и коллекциям",
        "search_go": "Найти",
        "demo_note": "Демо-пространство с образцами файлов. Всё, что вы добавите, остаётся в этой вкладке и "
                     "никуда не загружается.",
        "storage_title": "Содержимое медиатеки",
        "storage_total": "{n}, {size}",
        "account": "Демо-аккаунт",
        "account_menu": "Аккаунт",
        "account_note": "В демо-версии аккаунтов нет.",
        "account_signin": "Войти",
        "sort_label": "Сортировка",
        "sorts": (("date-desc", "Сначала новые"), ("date-asc", "Сначала старые"), ("name-asc", "Имя от А до Я"),
                  ("name-desc", "Имя от Я до А"), ("size-desc", "Сначала большие"), ("size-asc", "Сначала маленькие"),
                  ("kind", "По типу")),
        "view_label": "Вид",
        "view_grid": "Сетка",
        "view_list": "Список",
        "filter_label": "Фильтр по типу",
        "filter_all": "Все",
        "filter_starred": "Только избранное",
        "count_forms": ("файл", "файла", "файлов"),
        "count_shown": "Показано",
        "empty_title": "Подходящих файлов нет",
        "empty_text": "Попробуйте другое слово или сбросьте фильтры.",
        "empty_clear": "Сбросить фильтры",
        "col_name": "Имя",
        "col_type": "Тип",
        "col_size": "Размер",
        "col_modified": "Изменён",
        "col_owner": "Владелец",
        "star": "Добавить в избранное",
        "unstar": "Убрать из избранного",
        "download": "Скачать",
        "details": "Сведения",
        "details_close": "Закрыть сведения",
        "details_open": "Показать сведения",
        "preview_open": "Открыть просмотр",
        "share": "Поделиться",
        "file_page": "Открыть страницу файла",
        "meta_type": "Тип",
        "meta_format": "Формат",
        "meta_size": "Размер",
        "meta_dimensions": "Размеры",
        "meta_duration": "Длительность",
        "meta_pages": "Страниц",
        "meta_lines": "Строк",
        "meta_rate": "Частота",
        "meta_frames": "Кадров в секунду",
        "meta_modified": "Изменён",
        "meta_owner": "Владелец",
        "meta_collection": "Коллекция",
        "meta_tags": "Метки",
        "meta_bytes": "{n} байт",
        "you": "Вы",
        "preview_title": "Просмотр",
        "preview_prev": "Предыдущий файл",
        "preview_next": "Следующий файл",
        "preview_close": "Закрыть просмотр",
        "preview_loading": "Загрузка…",
        "preview_error": "Браузер не может воспроизвести этот файл. Скачайте его и откройте в другой "
                         "программе.",
        "preview_none": "Для этого типа файлов просмотра нет.",
        "page_of": "Страница 1 из {n}",
        "share_title": "Поделиться файлом",
        "share_link": "Ссылка на файл",
        "share_copy": "Копировать ссылку",
        "share_copied": "Ссылка скопирована",
        "share_copy_failed": "Копирование здесь недоступно. Выделите ссылку и скопируйте её.",
        "share_access": "Общий доступ",
        "share_anyone": "Все, у кого есть ссылка, могут смотреть",
        "share_invited": "Только приглашённые",
        "share_download": "Разрешить скачивание",
        "share_expiry": "Срок действия ссылки",
        "share_password": "Требовать пароль",
        "share_note": "Приглашения, срок действия и пароль работают только с аккаунтом, поэтому в демо они "
                      "выключены. Скопированная ссылка открывает страницу этого файла.",
        "share_title_collection": "Поделиться коллекцией",
        "share_link_collection": "Ссылка на коллекцию",
        "share_note_collection": "Приглашения, срок действия и пароль работают только с аккаунтом, поэтому в демо "
                                 "они выключены. Скопированная ссылка открывает страницу этой коллекции.",
        "upload_no_preview": "Добавлен. Такие файлы демо-версия не показывает.",
        "local_gone": "Файл больше не загружен в браузер. Добавьте его снова, чтобы посмотреть.",
        "share_done": "Готово",
        "upload_title": "Добавить файлы",
        "upload_demo": "Демо-режим: ничего не загружается. Браузер читает файлы, чтобы показать их, и забывает "
                       "их, когда вы уходите со страницы.",
        "upload_drop": "Перетащите сюда фото, видео, аудио или документы",
        "upload_or": "или",
        "upload_choose": "Выбрать файлы",
        "upload_limits": "До 20 файлов за раз, до 2 ГБ каждый.",
        "upload_waiting": "В очереди",
        "upload_reading": "Чтение файла…",
        "upload_preparing": "Подготовка просмотра…",
        "upload_ready": "Готов к просмотру на этом устройстве",
        "upload_unsupported": "Такие файлы демо-версия показать не может",
        "upload_too_big": "Файлы больше 2 ГБ не поддерживаются",
        "upload_broken": "Браузеру не удалось открыть этот файл",
        "upload_too_many": "Добавлены только первые 20 файлов.",
        "upload_done": "Закрыть",
        "upload_show": "Показать в медиатеке",
        "upload_toast": "Файлы готовы к просмотру на этом устройстве",
        "upload_toast_here": "Файлы можно посмотреть в окне загрузки",
        "local_title": "На этом устройстве",
        "local_note": "Не загружены. Исчезнут, если уйти со страницы или обновить её.",
        "local_remove": "Убрать",
        "local_badge": "Локально",
        "toast_starred": "Добавлено в избранное до ухода со страницы.",
        "toast_unstarred": "Убрано из избранного",
        "toast_close": "Закрыть",
        "overview_title": "Обзор",
        "overview_lead": "Вот что лежит в демо-пространстве. Каждый файл ниже настоящий: его можно открыть, "
                         "воспроизвести и скачать.",
        "overview_recent": "Недавние файлы",
        "overview_all": "Все файлы",
        "overview_collections": "Коллекции",
        "overview_all_collections": "Все коллекции",
        "overview_activity": "Последние события",
        "overview_actions": "Быстрые действия",
        "action_upload": "Добавить файлы",
        "action_upload_text": "Посмотреть свои файлы прямо здесь",
        "action_search": "Искать в медиатеке",
        "action_search_text": "Имена, форматы, метки и коллекции",
        "action_share": "Общий доступ",
        "action_share_text": "Ваши ссылки и присланные вам файлы",
        "activity_added": "{who} добавляет «{file}»",
        "activity_shared": "{who} открывает вам доступ к «{file}»",
        "activity_collection": "{who} обновляет коллекцию «{name}»",
        "activity_starred": "Вы добавили в избранное «{file}»",
        "library_lead": "Все файлы рабочего пространства. Ищите, фильтруйте по типу, сортируйте и открывайте "
                        "просмотр.",
        "library_lead_kind": "{kind} рабочего пространства. Выберите файл, чтобы увидеть сведения или открыть "
                             "просмотр.",
        "collections_title": "Коллекции",
        "collections_lead": "Проекты, кампании и серии, у каждой свои файлы.",
        "collection_meta": "{n} · обновлена {date}",
        "collection_members": "Участники",
        "collection_share": "Поделиться коллекцией",
        "collection_label": "Коллекция",
        "shared_title": "Общий доступ",
        "shared_lead": "Файлы, которыми с вами поделились, и созданные вами ссылки.",
        "shared_with": "Доступно вам",
        "shared_by": "Вы поделились",
        "shared_from": "От",
        "shared_to": "Кому",
        "shared_access": "Доступ",
        "shared_date": "Дата",
        "shared_expires": "Действует до",
        "access_view": "Просмотр",
        "access_comment": "Комментарии",
        "access_edit": "Редактирование",
        "access_link": "Все, у кого есть ссылка",
        "no_expiry": "Бессрочно",
        "file_more": "Ещё в этой коллекции",
        "file_back": "Назад в медиатеку",
        "help_title": "Справочный центр",
        "help_lead": "Ответы на частые вопросы о хранении, просмотре и отправке файлов.",
        "help_search": "Поиск по справке",
        "help_search_placeholder": "Введите вопрос, например «ссылка»",
        "help_empty": "По вашему запросу ответов нет.",
        "help_contact_title": "Нужна помощь?",
        "help_contact_text": "Поддержка отвечает по рабочим дням, обычно в течение нескольких часов.",
        "help_contact_button": "Написать в поддержку",
        "help_shortcuts": "Клавиши",
        "shortcuts": (("/", "Перейти к поиску"), ("Esc", "Закрыть просмотр, окно или сведения"),
                      ("← →", "Предыдущий или следующий файл в просмотре")),
        "help_topics": "Разделы",
        "faq": (
            ("С чего начать", (
                ("Что такое {brand}?",
                 "{brand} - онлайн-медиатека для фото, видео, аудио и документов. Файлы загружаются один раз, а "
                 "искать, смотреть, упорядочивать и отправлять их можно из любого современного браузера."),
                ("Нужен ли аккаунт, чтобы попробовать?",
                 "Нет. Демо-пространство на этом сайте заполнено образцами файлов и работает целиком в браузере: "
                 "поиск, просмотр и ссылки можно попробовать без регистрации."),
                ("Какие браузеры поддерживаются?",
                 "Актуальные версии Chrome, Edge, Firefox и Safari на компьютере и телефоне. Видео и аудио "
                 "воспроизводятся в тех форматах, которые умеет ваш браузер."),
            )),
            ("Загрузка и форматы", (
                ("Какие файлы можно хранить?",
                 "Любые. Просмотр доступен для распространённых изображений (JPEG, PNG, GIF, WebP, SVG), видео "
                 "(MP4, WebM), аудио (MP3, AAC, WAV, FLAC, Ogg) и документов (PDF и простой текст)."),
                ("Есть ли ограничение на размер файла?",
                 "В браузере можно добавить файл до 2 ГБ. Файлы передаются частями, поэтому прерванная загрузка "
                 "продолжается с места остановки."),
                ("Что происходит с файлами, добавленными в демо?",
                 "Ничего не покидает ваше устройство. Демо читает файлы локально, чтобы показать их, и забывает, "
                 "как только вы закрываете или обновляете страницу."),
            )),
            ("Просмотр и воспроизведение", (
                ("Почему не воспроизводится видео?",
                 "Видео проигрывает сам браузер, поэтому он должен поддерживать формат. MP4 с H.264 работает "
                 "почти везде; если файл не играет, скачайте его и откройте в плеере."),
                ("Можно ли переходить между файлами в просмотре?",
                 "Да. Кнопки со стрелками или клавиши ← и → открывают предыдущий или следующий файл, Esc "
                 "закрывает просмотр."),
            )),
            ("Общий доступ", (
                ("Как работают ссылки?",
                 "У каждого файла и коллекции может быть закрытая ссылка. Вы решаете, можно ли смотреть, "
                 "комментировать или скачивать, и можете отключить ссылку в любой момент."),
                ("Может ли ссылка истечь?",
                 "Да. Срок действия задаётся при создании ссылки или позже; после него ссылка перестаёт "
                 "работать сама."),
                ("Видно ли, когда открывали ссылку?",
                 "В тарифе для команд видно, когда ссылку открывали в последний раз и сколько раз, без слежки "
                 "за людьми на других сайтах."),
            )),
            ("Коллекции и порядок", (
                ("Что такое коллекция?",
                 "Коллекция собирает файлы проекта, кампании или клиента. Добавление в коллекцию не копирует "
                 "файл, поэтому места не прибавляется."),
                ("Зачем избранное?",
                 "Отмеченные файлы всегда под рукой в разделе «Избранное». В демо отметки хранятся, пока вы не "
                 "уйдёте со страницы."),
            )),
            ("Аккаунт и безопасность", (
                ("Как защищены мои файлы?",
                 "Соединения шифруются TLS, файлы хранятся зашифрованными. Открыть их могут только те, кому вы "
                 "дали доступ."),
                ("Как удалить свои данные?",
                 "Файлы и коллекции удаляются в любой момент. После закрытия аккаунта его файлы стираются из "
                 "хранилища в течение 30 дней."),
            )),
        ),
        "about_title": "О сервисе {brand}",
        "about_lead": "Мы делаем спокойные программы для тех, кто создаёт.",
        "about_story": (
            "{brand} появился в {year} году как небольшой инструмент для дизайн-студии, уставшей искать нужную "
            "версию файла. Он вырос в медиатеку для любых медиафайлов: просмотр открывается мгновенно, а ссылки "
            "уважают приватность.",
            "Мы независимая команда. Мы не показываем рекламу и не продаём данные: сервис оплачивают клиенты, и "
            "это делает наши приоритеты простыми.",
        ),
        "about_principles": "Во что мы верим",
        "principles": (
            ("Спокойный дизайн", "Понятные экраны, мало уведомлений и ничего, что отвлекает от работы."),
            ("Открытые форматы", "Файлы остаются в исходных форматах, и всё можно выгрузить."),
            ("Приватность прежде всего", "Никаких следящих скриптов, закрытые ссылки по умолчанию и "
                                         "отзываемый доступ."),
            ("Надёжность", "Аккуратная инженерия, проверенные восстановления и хранилище, которому мы доверяем "
                           "сами."),
        ),
        "about_offices": "Где нас найти",
        "about_cta": "Есть вопрос к команде?",
        "contact_title": "Контакты",
        "contact_lead": "Вопросы о тарифах, пробном периоде для команды или о медиатеке? Обычно мы отвечаем в "
                        "течение рабочего дня.",
        "contact_office": "Офис",
        "contact_phone": "Телефон",
        "contact_email": "Почта",
        "contact_hours": "Часы поддержки",
        "contact_hours_value": "Понедельник - пятница, 9:00-18:00",
        "contact_map": "Схема расположения офиса",
        "contact_form_title": "Напишите нам",
        "form_name": "Ваше имя",
        "form_email": "Электронная почта",
        "form_company": "Компания или команда",
        "form_message": "Сообщение",
        "form_password": "Пароль",
        "form_required": "Заполните это поле.",
        "form_bad_email": "Введите корректный адрес почты.",
        "form_check": "Проверьте отмеченные поля.",
        "form_contact_submit": "Отправить",
        "form_sent": "Спасибо! Эта демонстрационная форма не отправляет сообщения, напишите нам на {email}.",
        "contact_demo_note": "Форма работает в демо-режиме и ничего не отправляет. Написать нам можно на {email}.",
        "signin_title": "Вход",
        "signin_lead": "С возвращением. Войдите, чтобы открыть свою медиатеку.",
        "signin_demo_note": "Это демо-версия сайта: аккаунтов здесь нет.",
        "signin_submit": "Войти",
        "signin_note": "В демо-версии нет аккаунтов, поэтому вход отключён. Демо-пространство можно посмотреть "
                       "без аккаунта.",
        "signin_demo": "Открыть демо-пространство",
        "signin_side_title": "Ваши медиафайлы там, где вы",
        "signin_side_text": "Фото, видео, аудио и документы с мгновенным просмотром и закрытыми ссылками.",
        "privacy_page": "Политика конфиденциальности",
        "terms_page": "Условия использования",
        "legal_updated": "Обновлено",
        "privacy": (
            ("Кто мы", "{brand} предоставляет онлайн-хранилище, просмотр и отправку медиафайлов. Здесь сказано, "
                       "какие сведения мы обрабатываем и зачем. Вопросы можно прислать на {email}."),
            ("Этот сайт", "Сайт и демо-пространство работают в браузере. Формы на сайте не передают введённое на "
                          "наши серверы, а файлы, добавленные в демо, никуда не загружаются."),
            ("Ваши файлы", "Файлы аккаунта обрабатываются только для хранения, просмотра и отправки по вашему "
                           "указанию. Мы не смотрим ваши файлы и не используем их для рекламы."),
            ("Cookie и аналитика", "Сайт не ставит cookie и не загружает скриптов аналитики или рекламы."),
            ("Сроки хранения", "Файлы хранятся, пока открыт аккаунт. После закрытия они стираются в течение 30 "
                               "дней, резервные копии перезаписываются в течение 90 дней."),
            ("Ваши права", "Вы можете запросить копию своих данных, исправить их или попросить удалить, написав "
                           "на {email}."),
        ),
        "terms": (
            ("Пользование сервисом", "Пользуясь {brand}, вы принимаете эти условия. Демо-пространство "
                                     "предназначено для знакомства и содержит только образцы файлов."),
            ("Ваши материалы", "Все права на файлы остаются у вас. Вы разрешаете нам только хранить, "
                               "обрабатывать и показывать их, чтобы сервис работал."),
            ("Допустимое использование", "Не используйте сервис для хранения или распространения незаконного, "
                                         "для вреда другим или для помех работе сервиса."),
            ("Доступность", "Мы стараемся, чтобы сервис работал без перерывов, но не можем этого обещать. "
                            "Плановые работы объявляются заранее."),
            ("Изменения", "Условия могут меняться. О существенных изменениях мы сообщаем не позднее чем за 30 "
                          "дней."),
            ("Связь", "Вопросы об условиях можно прислать на {email}."),
        ),
        "missing_title": "Страница не найдена",
        "missing_text": "Возможно, страница переехала или ссылка неполная.",
        "missing_home": "На главную",
        "missing_app": "Открыть рабочую панель",
        "description_home": "{brand} - закрытая медиатека для фото, видео, аудио и документов: мгновенный "
                            "просмотр, коллекции и безопасные ссылки.",
        "description_overview": "Обзор демо-пространства {brand}: недавние файлы, коллекции и события.",
        "description_library": "Все файлы демо-пространства {brand}: поиск, фильтры, сортировка и просмотр.",
        "description_kind": "{kind} в демо-пространстве {brand}: просмотр, воспроизведение и скачивание "
                            "образцов.",
        "description_collections": "Коллекции демо-пространства {brand} собирают файлы по проектам.",
        "description_collection": "{name}: {blurb}",
        "description_shared": "Файлы, которыми с вами поделились, и ваши ссылки в демо-пространстве {brand}.",
        "description_file": "{title}: {kind}, {format}, {size}. Просмотр и скачивание в демо-пространстве "
                            "{brand}.",
        "description_help": "Справочный центр {brand}: загрузка, просмотр, ссылки, коллекции и безопасность.",
        "description_about": "О сервисе {brand}: независимая команда, которая делает спокойные программы для "
                             "медиафайлов.",
        "description_contact": "Связь с командой {brand}: тарифы, пробный период и поддержка.",
        "description_signin": "Вход в {brand}.",
        "og_alt": "{brand}: хранилище фото, видео, аудио и документов",
        "duration_seconds": "{n} с",
        "pages_forms": ("страница", "страницы", "страниц"),
        "lines_forms": ("строка", "строки", "строк"),
        "items_forms": ("файл", "файла", "файлов"),
        "size_units": ("байт", "КБ", "МБ", "ГБ"),
    },
}

ICONS = {
    "menu": '<path d="M4 7h16M4 12h16M4 17h16"/>',
    "close": '<path d="M6 6l12 12M18 6L6 18"/>',
    "arrow": '<path d="M5 12h14M13 6l6 6-6 6"/>',
    "back": '<path d="M19 12H5M11 18l-6-6 6-6"/>',
    "chevron": '<path d="M6 9l6 6 6-6"/>',
    "left": '<path d="M15 6l-6 6 6 6"/>',
    "right": '<path d="M9 6l6 6-6 6"/>',
    "check": '<path d="M5 12.5l4.5 4.5L19 7.5"/>',
    "search": '<circle cx="11" cy="11" r="6.5"/><path d="M16 16l4.5 4.5"/>',
    "user": '<circle cx="12" cy="8.5" r="3.5"/><path d="M5 20c.8-3.6 3.6-5.5 7-5.5s6.2 1.9 7 5.5"/>',
    "users": '<circle cx="9" cy="9" r="3.2"/><path d="M3.5 19c.7-3.2 2.9-4.8 5.5-4.8s4.8 1.6 5.5 4.8"/>'
             '<path d="M15.5 6.2a3 3 0 0 1 0 5.6M17 14.6c1.8.5 3 1.9 3.5 4.4"/>',
    "home": '<path d="M4 11l8-6.5 8 6.5"/><path d="M6 9.5V20h12V9.5"/><path d="M10 20v-5h4v5"/>',
    "grid": '<rect x="4" y="4" width="6.5" height="6.5" rx="1.5"/><rect x="13.5" y="4" width="6.5" height="6.5" '
            'rx="1.5"/><rect x="4" y="13.5" width="6.5" height="6.5" rx="1.5"/><rect x="13.5" y="13.5" width="6.5" '
            'height="6.5" rx="1.5"/>',
    "list": '<path d="M9 6.5h11M9 12h11M9 17.5h11"/><circle cx="5" cy="6.5" r="1"/><circle cx="5" cy="12" r="1"/>'
            '<circle cx="5" cy="17.5" r="1"/>',
    "photo": '<rect x="3.5" y="5" width="17" height="14" rx="2.5"/><circle cx="9" cy="10" r="1.8"/>'
             '<path d="M4 17l5-4.5 3.5 3 3-2.5 4.5 4"/>',
    "video": '<rect x="3.5" y="6" width="12" height="12" rx="2.5"/><path d="M15.5 10.5l5-3v9l-5-3"/>',
    "audio": '<path d="M9 18V6l10-2v12"/><circle cx="6.5" cy="18" r="2.5"/><circle cx="16.5" cy="16" r="2.5"/>',
    "doc": '<path d="M7 3.5h7l4.5 4.5v12a1 1 0 0 1-1 1H7a1 1 0 0 1-1-1v-15.5a1 1 0 0 1 1-1z"/>'
           '<path d="M14 3.5V8h4.5M9 12.5h6M9 16h6"/>',
    "folder": '<path d="M3.5 7.5a2 2 0 0 1 2-2h4l2 2.5h7a2 2 0 0 1 2 2v7.5a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2z"/>',
    "share": '<circle cx="17.5" cy="6" r="2.5"/><circle cx="6.5" cy="12" r="2.5"/><circle cx="17.5" cy="18" r="2.5"/>'
             '<path d="M8.8 10.8l6.4-3.6M8.8 13.2l6.4 3.6"/>',
    "link": '<path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1.2 1.2"/>'
            '<path d="M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1.2-1.2"/>',
    "download": '<path d="M12 4v11M7.5 10.5L12 15l4.5-4.5M5 19.5h14"/>',
    "upload": '<path d="M12 15.5V4.5M7.5 9L12 4.5 16.5 9M5 19.5h14"/>',
    "star": '<path d="M12 4l2.4 5 5.4.7-4 3.7 1 5.4L12 16.2l-4.8 2.6 1-5.4-4-3.7 5.4-.7z"/>',
    "eye": '<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" '
           'r="2.8"/>',
    "info": '<circle cx="12" cy="12" r="8.5"/><path d="M12 11v5.5M12 7.8v.4"/>',
    "lock": '<rect x="5" y="10.5" width="14" height="10" rx="2"/><path d="M8 10.5V8a4 4 0 0 1 8 0v2.5"/>',
    "shield": '<path d="M12 3.5l7 2.6v5.4c0 4.4-2.9 7.7-7 9-4.1-1.3-7-4.6-7-9V6.1z"/><path d="M9 12l2.2 2.2L15.2 10"/>',
    "clock": '<circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/>',
    "play": '<path d="M8 5.5v13l10.5-6.5z"/>',
    "plus": '<path d="M12 5v14M5 12h14"/>',
    "sort": '<path d="M7 4.5v15M4 16.5l3 3 3-3M17 19.5v-15M14 7.5l3-3 3 3"/>',
    "filter": '<path d="M4 6h16M7 12h10M10 18h4"/>',
    "layers": '<path d="M12 4l8.5 4.5L12 13 3.5 8.5z"/><path d="M3.5 12.5L12 17l8.5-4.5M3.5 16.5L12 21l8.5-4.5"/>',
    "cloud": '<path d="M7 18.5h10a4 4 0 0 0 .6-8 5.5 5.5 0 0 0-10.6-1.2A4.6 4.6 0 0 0 7 18.5z"/>',
    "sparkle": '<path d="M12 4v4M12 16v4M4 12h4M16 12h4M6.3 6.3l2.5 2.5M15.2 15.2l2.5 2.5M6.3 17.7l2.5-2.5'
               'M15.2 8.8l2.5-2.5"/>',
    "pin": '<path d="M12 21c-4.2-4.6-6.5-8-6.5-11a6.5 6.5 0 0 1 13 0c0 3-2.3 6.4-6.5 11z"/><circle cx="12" cy="10" '
           'r="2.4"/>',
    "mail": '<rect x="3.5" y="5.5" width="17" height="13" rx="2"/><path d="M4.5 7.5l7.5 6 7.5-6"/>',
    "phone": '<path d="M6.5 3.5h3l1.6 4.2-2.1 1.5c1 2.2 2.6 3.8 4.8 4.8l1.5-2.1 4.2 1.6v3c0 1.1-.9 2-2 2'
             'C10 18.5 5.5 14 4.5 5.5c0-1.1.9-2 2-2z"/>',
    "help": '<circle cx="12" cy="12" r="8.5"/><path d="M9.6 9.5a2.5 2.5 0 0 1 4.8.9c0 1.7-2.4 2.1-2.4 3.6M12 17v.3"/>',
    "keyboard": '<rect x="3" y="6.5" width="18" height="11" rx="2"/><path d="M7 10h.01M10.5 10h.01M14 10h.01'
                'M17 10h.01M7.5 14h9"/>',
    "trash": '<path d="M5 7h14M10 7V5h4v2M7 7l1 12.5h8L17 7"/>',
    "external": '<path d="M14 4.5h5.5V10M19.5 4.5L11 13M17 14.5v4a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1v-10a1 1 0 0 1 1-1h4"/>',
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
# Продукт - рабочий инструмент, поэтому почти все пары гротескные.
FONT_PAIRS = (
    (SANS, SANS, "700", "-0.022em"),
    ('"Avenir Next", "Segoe UI Variable Display", "Segoe UI", system-ui, -apple-system, Arial, sans-serif', SANS,
     "700", "-0.02em"),
    ('"Helvetica Neue", Helvetica, "Segoe UI", Arial, sans-serif', SANS, "700", "-0.028em"),
    ('"SF Pro Display", "Segoe UI Variable Display", system-ui, -apple-system, Roboto, Arial, sans-serif', SANS,
     "650", "-0.025em"),
    ('Charter, "Bitstream Charter", "Sitka Text", Cambria, Georgia, serif', SANS, "700", "-0.012em"),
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
    """Заливка кнопки и цвет текста на ней с контрастом не ниже AA."""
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


# Имена классов: у каждой роли свой набор синонимов, наборы не пересекаются и
# не совпадают с постоянными именами вёрстки.
CLASS_NAMES = {
    "wrap": ("wrap", "container", "inner", "frame"),
    "header": ("site-header", "masthead", "topnav", "head"),
    "brand": ("brand", "site-title", "logo", "name"),
    "menu": ("menu", "drawer", "navbox", "burger"),
    "nav": ("nav", "site-nav", "links", "primary-nav"),
    "hero": ("hero", "banner", "intro", "cover"),
    "section": ("section", "block", "band", "row"),
    "card": ("card", "tile", "entry", "box"),
    "button": ("button", "btn", "action-link", "pill"),
    "form": ("form", "fields", "request", "panel-form"),
    "field": ("field", "control", "input-row", "group"),
    "note": ("note", "lead-text", "summary", "muted"),
    "footer": ("site-footer", "foot", "colophon", "bottom"),
    "crumbs": ("crumbs", "breadcrumb", "path", "trail"),
    "files": ("files", "file-grid", "catalog", "gallery"),
    "file": ("file", "asset", "media-item", "record"),
    "sidebar": ("sidebar", "side-nav", "rail", "aside-nav"),
    "panel": ("inspector", "details-panel", "sheet", "info-panel"),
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
  --shadow-sm: 0 1px 2px rgba(16, 24, 40, 0.06), 0 1px 3px rgba(16, 24, 40, 0.08);
  --shadow-md: 0 12px 28px -10px rgba(16, 24, 40, 0.2), 0 4px 10px -4px rgba(16, 24, 40, 0.08);
  --shadow-lg: 0 28px 60px -16px rgba(16, 24, 40, 0.3);
  --head: $font_head;
  --body: $font_body;
  --mono: ui-monospace, "SF Mono", Menlo, Consolas, "Liberation Mono", monospace;
  --speed: 0.18s;
  --ease: cubic-bezier(0.2, 0.7, 0.2, 1);
  --u0: $primary;
  --u1: $accent;
  --u2: #3f9b8a;
  --u3: #8b93a7;
}
*, *::before, *::after { box-sizing: border-box; }
html { -webkit-text-size-adjust: 100%; }
body { margin: 0; background: var(--bg); color: var(--ink); font-family: var(--body); font-size: 1rem; line-height: 1.6; -webkit-font-smoothing: antialiased; text-rendering: optimizeLegibility; }
[hidden] { display: none !important; }
img, svg, video { display: block; max-width: 100%; }
img { height: auto; }
a { color: var(--primary); text-decoration: none; transition: color var(--speed) var(--ease); }
a:hover { color: var(--accent-ink); }
button, input, select, textarea { font: inherit; color: inherit; }
button { cursor: pointer; }
:focus-visible { outline: 2px solid var(--primary); outline-offset: 2px; box-shadow: 0 0 0 5px var(--ring); }
.$footer :focus-visible, .$section.deep :focus-visible, .cta-band :focus-visible, .auth-art :focus-visible,
.viewer :focus-visible, .$button.primary:focus-visible, .$button.accent:focus-visible { outline-color: #ffffff; box-shadow: 0 0 0 5px rgba(0, 0, 0, 0.45); }
h1, h2, h3 { font-family: var(--head); font-weight: $head_weight; letter-spacing: $head_spacing; line-height: 1.15; margin: 0 0 0.5em; color: var(--ink); }
h1 { font-size: clamp(2rem, 4vw, 3.3rem); }
h2 { font-size: clamp(1.5rem, 2.6vw, 2.15rem); }
h1, h2 { text-wrap: balance; }
h3 { font-size: 1.15rem; }
p { margin: 0 0 1em; }
kbd { font-family: var(--mono); font-size: 0.78rem; padding: 2px 7px; border: 1px solid var(--line); border-bottom-width: 2px; border-radius: 6px; background: var(--surface); color: var(--muted); }
.icon { width: 20px; height: 20px; flex: none; fill: none; stroke: currentColor; stroke-width: 1.7; stroke-linecap: round; stroke-linejoin: round; }
.visually-hidden { position: absolute !important; width: 1px; height: 1px; padding: 0; margin: -1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; border: 0; }
.skip { position: absolute; left: 16px; top: -80px; z-index: 100; background: var(--ink); color: #fff; padding: 10px 16px; border-radius: 10px; }
.skip:focus { top: 16px; color: #fff; }
.eyebrow { font-size: 0.8rem; font-weight: 700; letter-spacing: 0.12em; text-transform: uppercase; color: var(--accent-ink); margin: 0 0 12px; }
.lead { font-size: 1.15rem; color: var(--muted); max-width: 62ch; }
.$note { color: var(--muted); font-size: 1.08rem; max-width: 60ch; }
.more { display: inline-flex; align-items: center; gap: 6px; font-weight: 600; }
.more .icon { width: 18px; height: 18px; transition: transform var(--speed) var(--ease); }
.more:hover .icon { transform: translateX(3px); }
.h-small { font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.1em; color: var(--muted); font-family: var(--body); font-weight: 700; margin-bottom: 12px; }

/* кнопки */
.$button { display: inline-flex; align-items: center; justify-content: center; gap: 8px; min-height: 44px; padding: 0 20px; border-radius: var(--btn-radius); border: 1px solid transparent; font-weight: 600; font-size: 0.97rem; line-height: 1; white-space: nowrap; text-decoration: none; transition: background var(--speed) var(--ease), color var(--speed) var(--ease), border-color var(--speed) var(--ease), box-shadow var(--speed) var(--ease), transform var(--speed) var(--ease); }
.$button .icon { width: 18px; height: 18px; }
.$button.primary { background: var(--primary); color: var(--on-primary); }
.$button.primary:hover { background: var(--primary-strong); color: var(--on-primary); }
.$button.accent { background: var(--accent); color: var(--on-accent); }
.$button.accent:hover { background: var(--accent-strong); color: var(--on-accent); }
.$button.outline { background: var(--surface); color: var(--ink); border-color: var(--line); }
.$button.outline:hover { border-color: var(--primary); color: var(--primary); }
.$button.large { min-height: 52px; padding: 0 26px; font-size: 1.02rem; }
.$button.full { width: 100%; }
.$button:active { transform: translateY(1px); }
.icon-btn { flex: none; display: inline-grid; place-items: center; width: 40px; height: 40px; border-radius: 10px; border: 1px solid transparent; background: transparent; color: var(--ink); transition: background var(--speed) var(--ease), color var(--speed) var(--ease); }
.icon-btn:hover { background: var(--tint); color: var(--primary); }
.star-toggle[aria-pressed="true"] { color: #d4a017; }
.star-toggle[aria-pressed="true"] .icon, .star-btn[aria-pressed="true"] .icon { fill: currentColor; }

/* шапка сайта */
.$wrap { width: 100%; max-width: 1200px; margin: 0 auto; padding: 0 24px; }
.$header { position: sticky; top: 0; z-index: 50; background: rgba(255, 255, 255, 0.86); backdrop-filter: saturate(1.4) blur(12px); border-bottom: 1px solid var(--line); }
.bar { display: flex; align-items: center; gap: 28px; min-height: 68px; }
.$brand { display: inline-flex; align-items: center; gap: 10px; color: var(--ink); font-weight: 700; font-size: 1.12rem; letter-spacing: -0.01em; }
.$brand:hover { color: var(--ink); }
.$brand .emblem { width: 34px; height: 34px; border-radius: 9px; }
.$brand.light, .$brand.light:hover { color: #ffffff; }
.wm-b { margin-left: 0.28em; font-weight: 400; opacity: 0.75; }
.$nav { display: flex; gap: 4px; margin-right: auto; }
.$nav a { color: var(--ink); padding: 8px 12px; border-radius: 8px; font-weight: 500; font-size: 0.97rem; }
.$nav a:hover { background: var(--tint); color: var(--primary); }
.$nav a[aria-current="page"] { color: var(--primary); }
.bar-end { display: flex; align-items: center; gap: 10px; margin-left: auto; }
.signin { color: var(--ink); font-weight: 600; padding: 8px 10px; }
.$menu { display: none; position: relative; }
.$menu > summary { list-style: none; cursor: pointer; display: grid; place-items: center; width: 44px; height: 44px; border-radius: 10px; border: 1px solid var(--line); background: var(--surface); }
.$menu > summary::-webkit-details-marker { display: none; }
.menu-panel { position: absolute; right: 0; top: 54px; min-width: 240px; display: grid; gap: 2px; padding: 8px; background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius); box-shadow: var(--shadow-lg); }
.menu-panel a { padding: 10px 12px; border-radius: 8px; color: var(--ink); font-weight: 500; }
.menu-panel a:hover { background: var(--tint); }

/* первый экран */
.$hero { position: relative; overflow: hidden; padding: 72px 0 88px; background: radial-gradient(1100px 520px at 85% 0%, $ring, transparent 70%), var(--bg); }
.hero-grid { display: grid; grid-template-columns: minmax(0, 0.95fr) minmax(0, 1.05fr); gap: 56px; align-items: center; }
.$hero.center .hero-grid { grid-template-columns: minmax(0, 1fr); text-align: center; }
.$hero.center .hero-copy { max-width: 760px; margin: 0 auto; }
.$hero.center .lead { margin-left: auto; margin-right: auto; }
.$hero.center .actions, .$hero.center .hero-note { justify-content: center; }
.$hero.center .hero-visual { max-width: 980px; margin: 8px auto 0; width: 100%; }
.hero-copy h1 { margin-bottom: 20px; font-size: clamp(2.2rem, 3.7vw, 3.15rem); }
.actions { display: flex; flex-wrap: wrap; gap: 12px; margin: 28px 0 18px; }
.hero-note { display: flex; align-items: center; gap: 8px; color: var(--muted); font-size: 0.92rem; margin: 0; }
.hero-note .icon { color: var(--primary); width: 18px; height: 18px; }

/* окно продукта */
.mock { position: relative; background: var(--surface); border: 1px solid var(--line); border-radius: 18px; box-shadow: var(--shadow-lg); overflow: hidden; }
.mock-top { display: flex; align-items: center; gap: 12px; padding: 12px 14px; border-bottom: 1px solid var(--line); }
.mock-find { flex: 1; display: flex; align-items: center; gap: 8px; height: 34px; padding: 0 12px; border-radius: 9px; background: var(--tint); color: var(--muted); font-size: 0.82rem; white-space: nowrap; overflow: hidden; }
.mock-find .icon, .mock-up .icon { width: 16px; height: 16px; }
.mock-up { display: inline-flex; align-items: center; gap: 6px; height: 34px; padding: 0 12px; border-radius: 9px; background: var(--primary); color: var(--on-primary); font-size: 0.82rem; font-weight: 600; }
.mock-body { display: grid; grid-template-columns: 150px 1fr; }
.mock-side { list-style: none; margin: 0; padding: 14px 10px; display: grid; gap: 2px; align-content: start; border-right: 1px solid var(--line); }
.mock-side li { display: flex; align-items: center; gap: 8px; padding: 7px 10px; border-radius: 8px; font-size: 0.82rem; color: var(--muted); }
.mock-side li .icon { width: 16px; height: 16px; }
.mock-side li.on { background: var(--tint); color: var(--primary); font-weight: 600; }
.mock-grid { list-style: none; margin: 0; padding: 14px; display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; }
.m-tile { min-width: 0; }
.m-thumb { position: relative; display: block; aspect-ratio: 4 / 3; border-radius: 10px; overflow: hidden; background: var(--tint); }
.m-thumb img { width: 100%; height: 100%; object-fit: cover; }
.k-doc .m-thumb img { object-fit: contain; padding: 8px; filter: drop-shadow(0 4px 8px rgba(16, 24, 40, 0.14)); }
.m-name { display: block; margin-top: 6px; font-size: 0.78rem; font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.m-meta { display: block; font-size: 0.7rem; color: var(--muted); }
.play { position: absolute; inset: 0; margin: auto; width: 38px; height: 38px; display: grid; place-items: center; border-radius: 50%; background: rgba(255, 255, 255, 0.92); color: var(--primary); box-shadow: var(--shadow-sm); }
.play .icon { width: 18px; height: 18px; fill: currentColor; margin-left: 2px; }
.hero-visual { position: relative; padding: 0 28px 36px 0; }
.mock-card { position: absolute; right: 0; bottom: 0; width: 232px; z-index: 2; padding: 10px; display: grid; gap: 4px; background: var(--surface); border: 1px solid var(--line); border-radius: 14px; box-shadow: var(--shadow-md); font-size: 0.76rem; color: var(--muted); }
.mock-card strong { color: var(--ink); font-size: 0.86rem; }
.mock-share { display: flex; align-items: center; gap: 6px; margin-top: 4px; padding: 6px 8px; border-radius: 8px; background: var(--tint); color: var(--primary); font-weight: 600; }
.mock-share .icon { width: 14px; height: 14px; }

/* полоса форматов */
.formats { border-top: 1px solid var(--line); border-bottom: 1px solid var(--line); background: var(--surface); padding: 22px 0; }
.formats .$wrap { display: flex; flex-wrap: wrap; align-items: center; gap: 12px 24px; }
.formats p { margin: 0; color: var(--muted); font-weight: 600; font-size: 0.92rem; }
.formats ul { list-style: none; margin: 0; padding: 0; display: flex; flex-wrap: wrap; gap: 8px; }
.formats li { font-family: var(--mono); font-size: 0.8rem; padding: 4px 10px; border-radius: 999px; border: 1px solid var(--line); color: var(--ink); background: var(--bg); }

/* разделы */
.$section { padding: 96px 0; }
.$section.compact { padding: 64px 0; }
.$section.tinted { background: var(--tint); }
.$section.deep { background: var(--deep); color: #ffffff; }
.$section.deep h2, .$section.deep h3 { color: #ffffff; }
.$section.deep .$note, .$section.deep p { color: var(--deep-soft); }
.$section.deep .eyebrow { color: #ffffff; opacity: 0.8; }
.section-head { max-width: 720px; margin-bottom: 48px; }
.section-head.center { margin-left: auto; margin-right: auto; text-align: center; }
.section-head.center .$note { margin-left: auto; margin-right: auto; }
.center-title { text-align: center; margin-bottom: 40px; }

.type-grid { list-style: none; margin: 0; padding: 0; display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 20px; }
.type-card a { display: flex; flex-direction: column; height: 100%; color: var(--ink); background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius-lg); overflow: hidden; transition: box-shadow var(--speed) var(--ease), transform var(--speed) var(--ease), border-color var(--speed) var(--ease); }
.type-card a:hover { box-shadow: var(--shadow-md); transform: translateY(-3px); border-color: transparent; color: var(--ink); }
.type-thumb { display: block; aspect-ratio: 16 / 10; background: var(--tint); overflow: hidden; }
.type-thumb img { width: 100%; height: 100%; object-fit: cover; transition: transform 0.5s var(--ease); }
.type-card a:hover .type-thumb img { transform: scale(1.04); }
.k-doc .type-thumb img, .k-doc .thumb img { object-fit: contain; padding: 12px; filter: drop-shadow(0 6px 12px rgba(16, 24, 40, 0.14)); }
.type-body { display: flex; flex-direction: column; gap: 8px; padding: 20px 22px 24px; flex: 1; }
.type-body h3 { margin: 4px 0 0; }
.type-body p { color: var(--muted); font-size: 0.95rem; margin: 0; flex: 1; }
.type-icon { display: inline-grid; place-items: center; width: 40px; height: 40px; border-radius: 11px; background: var(--tint); color: var(--primary); }
.type-body .more { margin-top: 8px; color: var(--primary); }

.$section.features { padding-top: 16px; }
.split { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1.1fr); gap: 64px; align-items: center; padding: 40px 0; }
.split + .split { border-top: 1px solid var(--line); }
.split.flip .split-copy { order: 2; }
.split-copy p { color: var(--muted); font-size: 1.06rem; }
.ticks { list-style: none; margin: 18px 0 0; padding: 0; display: grid; gap: 10px; }
.ticks li { display: flex; gap: 10px; align-items: flex-start; }
.ticks .icon { color: var(--primary); width: 20px; height: 20px; margin-top: 2px; }
.split-art { min-width: 0; }

/* фрагменты интерфейса на главной */
.snip { background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius-lg); box-shadow: var(--shadow-md); padding: 20px; }
.snip ul { list-style: none; margin: 0; padding: 0; }
.snip small { display: block; color: var(--muted); font-size: 0.78rem; }
.snip-find { display: flex; align-items: center; gap: 10px; height: 46px; padding: 0 14px; border: 2px solid var(--primary); border-radius: 12px; box-shadow: 0 0 0 4px var(--ring); }
.snip-find span::after { content: ""; display: inline-block; width: 2px; height: 1.1em; margin-left: 2px; vertical-align: -0.18em; background: var(--primary); animation: blink 1.1s steps(1) infinite; }
.snip-chips { display: flex; flex-wrap: wrap; gap: 8px; margin: 14px 0; }
.snip-chips span { padding: 5px 12px; border-radius: 999px; border: 1px solid var(--line); font-size: 0.85rem; }
.snip-chips span.on { background: var(--ink); color: #ffffff; border-color: var(--ink); }
.snip-search li { display: flex; align-items: center; gap: 12px; padding: 8px; border-radius: 10px; }
.snip-search li:first-child { background: var(--tint); }
.snip-search img { width: 64px; height: 44px; object-fit: cover; border-radius: 8px; }
.snip-preview { display: grid; gap: 14px; }
.snip-video { position: relative; border-radius: 12px; overflow: hidden; }
.snip-video img { width: 100%; }
.snip-video .len-badge, .thumb .len-badge, .m-thumb .len-badge { position: absolute; right: 8px; bottom: 8px; }
.snip-audio { display: flex; align-items: center; gap: 14px; padding: 10px; border: 1px solid var(--line); border-radius: 12px; }
.snip-audio img { width: 120px; height: 72px; object-fit: cover; border-radius: 8px; }
.snip-title { display: flex; align-items: center; gap: 8px; margin: 0 0 14px; }
.snip-title .icon { color: var(--primary); }
.snip-file { display: flex; align-items: center; gap: 12px; margin: 0 0 14px; font-weight: 600; }
.snip-file img { width: 44px; height: 58px; object-fit: contain; background: var(--tint); border-radius: 6px; padding: 3px; }
.snip-link { display: flex; align-items: center; gap: 10px; padding: 10px 12px; border-radius: 10px; background: var(--tint); font-size: 0.9rem; }
.snip-link span { flex: 1; color: var(--muted); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.snip-link b { color: var(--primary); }
.snip-people { display: flex; align-items: center; gap: 6px; margin: 14px 0 10px; }
.snip-people span:last-child { margin-left: auto; color: var(--muted); font-size: 0.88rem; }
.snip-row { display: flex; align-items: center; gap: 8px; margin: 0; color: var(--muted); font-size: 0.9rem; }
.snip-coll ul { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px; }
.snip-coll b { display: block; margin-top: 10px; }

.steps { list-style: none; margin: 0; padding: 0; display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 24px; counter-reset: step; }
.steps li { background: var(--surface); border-radius: var(--radius-lg); padding: 28px; border: 1px solid var(--line); }
.step-n { display: inline-block; font-family: var(--mono); font-size: 0.85rem; font-weight: 700; color: var(--accent-ink); margin-bottom: 18px; padding: 4px 10px; border-radius: 999px; background: var(--tint); }
.steps p { color: var(--muted); margin: 0; }
.points { list-style: none; margin: 0; padding: 0; display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 28px; }
.points .icon-badge { background: rgba(255, 255, 255, 0.1); color: #ffffff; }
.points p { margin: 0; font-size: 0.95rem; }
.icon-badge { display: inline-grid; place-items: center; width: 44px; height: 44px; border-radius: 12px; background: var(--tint); color: var(--primary); margin-bottom: 14px; flex: none; }

.plans { list-style: none; margin: 0 auto; padding: 0; display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 20px; max-width: 1040px; }
.plan { position: relative; display: flex; flex-direction: column; padding: 30px; background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius-lg); }
.plan.popular { border: 2px solid var(--primary); box-shadow: var(--shadow-md); }
.plan .ticks { margin: 20px 0 28px; flex: 1; }
.plan-for { color: var(--muted); margin: 0; }
.price { font-family: var(--head); font-size: 2.6rem; font-weight: $head_weight; letter-spacing: -0.02em; margin: 14px 0 0; line-height: 1.1; }
.price small { display: block; font-family: var(--body); font-size: 0.85rem; font-weight: 400; color: var(--muted); letter-spacing: 0; }
.ribbon { position: absolute; top: -13px; left: 30px; padding: 4px 12px; border-radius: 999px; background: var(--primary); color: var(--on-primary); font-size: 0.78rem; font-weight: 700; }

.faq-teaser { max-width: 820px; margin: 0 auto; }
.faq-teaser .more { margin-top: 20px; }
.faq { border-bottom: 1px solid var(--line); }
.faq summary { list-style: none; cursor: pointer; display: flex; align-items: center; justify-content: space-between; gap: 16px; padding: 20px 2px; font-weight: 600; font-size: 1.05rem; }
.faq summary::-webkit-details-marker { display: none; }
.faq summary .icon { transition: transform var(--speed) var(--ease); color: var(--muted); }
.faq[open] summary .icon { transform: rotate(180deg); }
.answer { padding: 0 2px 20px; color: var(--muted); max-width: 70ch; }

.cta-band { display: flex; align-items: center; justify-content: space-between; gap: 32px; padding: 48px; border-radius: var(--radius-lg); background: var(--primary); color: var(--on-primary); }
.cta-band h2 { color: var(--on-primary); margin-bottom: 8px; }
.cta-band p { margin: 0; opacity: 0.88; max-width: 56ch; }

/* подвал */
.$footer { background: var(--deep); color: var(--deep-soft); padding: 64px 0 36px; font-size: 0.95rem; }
.$footer h2 { color: #ffffff; font-size: 0.85rem; text-transform: uppercase; letter-spacing: 0.1em; font-family: var(--body); margin-bottom: 14px; }
.$footer a { color: var(--deep-soft); }
.$footer a:hover { color: #ffffff; }
.foot-grid { display: grid; grid-template-columns: 1.6fr 1fr 1fr 1.4fr; gap: 40px; }
.foot-grid ul { list-style: none; margin: 0; padding: 0; display: grid; gap: 10px; }
.foot-brand p { margin-top: 16px; max-width: 34ch; }
.foot-contact li { display: flex; gap: 10px; align-items: flex-start; }
.foot-contact .icon { width: 18px; height: 18px; margin-top: 3px; }
.foot-bottom { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 12px; margin-top: 48px; padding-top: 24px; border-top: 1px solid rgba(255, 255, 255, 0.14); }
.foot-links { display: flex; gap: 20px; }
.foot-note { margin: 16px 0 0; font-size: 0.82rem; opacity: 0.8; }

/* внутренние страницы сайта */
.page-head { padding: 56px 0 8px; }
.page-head h1 { margin-bottom: 12px; }
.$crumbs { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; font-size: 0.88rem; color: var(--muted); margin-bottom: 16px; }
.$crumbs .sep { opacity: 0.5; }
.prose { max-width: 72ch; }
.prose h2 { font-size: 1.3rem; margin-top: 2em; }
.prose p { color: var(--ink); }
.updated { color: var(--muted); font-size: 0.92rem; }
.help-layout { display: grid; grid-template-columns: 260px minmax(0, 1fr); gap: 56px; align-items: start; }
.help-aside { position: sticky; top: 92px; }
.topic-list { list-style: none; margin: 0 0 28px; padding: 0; display: grid; gap: 2px; }
.topic-list a { display: block; padding: 8px 12px; border-radius: 8px; color: var(--ink); font-weight: 500; }
.topic-list a:hover { background: var(--tint); color: var(--primary); }
.help-card { padding: 18px; border-radius: var(--radius); background: var(--tint); }
.keys { list-style: none; margin: 0; padding: 0; display: grid; gap: 10px; font-size: 0.9rem; }
.keys li { display: flex; gap: 10px; align-items: center; }
.help-search { margin-bottom: 24px; }
.help-search label { display: block; font-weight: 600; margin-bottom: 8px; }
.help-search .find { max-width: none; height: 52px; }
.faq-group { margin-bottom: 40px; scroll-margin-top: 92px; }
.faq-group h2 { font-size: 1.35rem; margin-bottom: 4px; }
.help-empty { padding: 24px; border-radius: var(--radius); background: var(--tint); color: var(--muted); }
.cta-card { display: flex; align-items: center; justify-content: space-between; gap: 24px; padding: 28px; border-radius: var(--radius-lg); border: 1px solid var(--line); background: var(--surface); margin-top: 24px; }
.cta-card h2 { font-size: 1.3rem; margin-bottom: 6px; }
.cta-card p { margin: 0; color: var(--muted); }
.about-grid { display: grid; grid-template-columns: minmax(0, 1.1fr) minmax(0, 0.9fr); gap: 56px; align-items: center; }
.about-grid .prose p { font-size: 1.1rem; }
.collage { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }
.collage img { width: 100%; height: 100%; object-fit: cover; border-radius: var(--radius-lg); aspect-ratio: 4 / 3; }
.collage img:first-child { grid-column: span 2; aspect-ratio: 16 / 8; }
.principles { list-style: none; margin: 0; padding: 0; display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 20px; }
.principles .$card { background: var(--surface); padding: 26px; border-radius: var(--radius-lg); border: 1px solid var(--line); }
.principles p { color: var(--muted); margin: 0; font-size: 0.95rem; }
.office { display: grid; grid-template-columns: minmax(0, 0.9fr) minmax(0, 1.1fr); gap: 48px; align-items: center; }
.office p { display: flex; gap: 10px; align-items: center; }
.office-map { width: 100%; height: auto; border-radius: var(--radius-lg); border: 1px solid var(--line); }
.contact-layout { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); gap: 48px; align-items: start; }
.info-list { list-style: none; margin: 0 0 28px; padding: 0; display: grid; gap: 18px; }
.info-list li { display: flex; gap: 16px; align-items: flex-start; }
.info-list .icon-badge { margin: 0; }
.info-list strong { display: block; }
.form-card { background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius-lg); padding: 32px; box-shadow: var(--shadow-sm); }
.form-card h2 { font-size: 1.4rem; }
.$field { margin-bottom: 18px; }
.$field label, .field-label { display: block; font-weight: 600; margin-bottom: 6px; font-size: 0.95rem; }
.req { color: var(--accent-ink); }
.$field input, .$field textarea, .copy-row input, select, .help-search input { width: 100%; min-height: 46px; padding: 10px 14px; border: 1px solid var(--line); border-radius: 10px; background: var(--surface); transition: border-color var(--speed) var(--ease), box-shadow var(--speed) var(--ease); }
.$field input:focus, .$field textarea:focus, .copy-row input:focus, select:focus { outline: none; border-color: var(--primary); box-shadow: 0 0 0 4px var(--ring); }
.$field input[aria-invalid="true"], .$field textarea[aria-invalid="true"] { border-color: #c2410c; }
.field-error { color: #b42318; font-size: 0.86rem; min-height: 1.2em; margin-top: 4px; }
.form-msg { margin-top: 16px; padding: 14px 16px; border-radius: 10px; background: #fef3f2; color: #912018; }
.form-msg.ok { background: var(--tint); color: var(--ink); }
.form-links { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 12px; margin: 18px 0 0; font-size: 0.95rem; }
.auth { display: grid; grid-template-columns: 1fr 1fr; min-height: calc(100vh - 69px); }
.auth-art { background: var(--deep); color: #ffffff; padding: 64px; display: flex; flex-direction: column; justify-content: center; }
.auth-title { color: #ffffff; max-width: 18ch; font-family: var(--head); font-weight: $head_weight; letter-spacing: $head_spacing; font-size: clamp(1.5rem, 2.6vw, 2.15rem); line-height: 1.15; }
.auth-art p:not(.auth-title) { color: var(--deep-soft); max-width: 40ch; }
.auth-stack { position: relative; height: 260px; margin-bottom: 40px; max-width: 420px; }
.auth-stack img { position: absolute; width: 62%; border-radius: 14px; box-shadow: var(--shadow-lg); border: 4px solid #ffffff; }
.auth-stack img:nth-child(1) { left: 0; top: 30px; transform: rotate(-5deg); }
.auth-stack img:nth-child(2) { left: 22%; top: 0; transform: rotate(2deg); }
.auth-stack img:nth-child(3) { left: 38%; top: 70px; transform: rotate(6deg); }
.auth-panel { display: grid; place-items: center; padding: 48px 24px; }
.auth-panel .form-card { width: 100%; max-width: 440px; }
.notfound { padding: 120px 0; text-align: center; }
.notfound .code { font-family: var(--head); font-size: clamp(5rem, 14vw, 9rem); font-weight: $head_weight; line-height: 1; margin: 0; color: var(--primary); opacity: 0.18; }
.notfound .actions { justify-content: center; }

/* рабочая панель: каркас */
body.in-app { background: var(--bg); }
.app-shell { display: grid; grid-template-columns: 264px minmax(0, 1fr); min-height: 100vh; }
.$sidebar { position: sticky; top: 0; height: 100vh; overflow-y: auto; display: flex; flex-direction: column; gap: 18px; padding: 18px 14px; background: var(--surface); border-right: 1px solid var(--line); }
.side-top { display: flex; align-items: center; justify-content: space-between; padding: 4px 6px; }
.side-close { display: none; }
.side-list { list-style: none; margin: 0; padding: 0; display: grid; gap: 2px; }
.side-link { display: flex; align-items: center; gap: 12px; padding: 9px 12px; border-radius: 10px; color: var(--ink); font-weight: 500; font-size: 0.95rem; }
.side-link .icon { color: var(--muted); }
.side-link:hover { background: var(--tint); color: var(--ink); }
.side-link[aria-current="page"] { background: var(--tint); color: var(--primary); font-weight: 600; }
.side-link[aria-current="page"] .icon { color: var(--primary); }
.side-link.sub { padding-left: 24px; font-size: 0.92rem; }
.side-link.sub .icon { width: 18px; height: 18px; }
.side-count { margin-left: auto; font-size: 0.78rem; color: var(--muted); font-variant-numeric: tabular-nums; }
.usage { margin-top: auto; padding: 16px; border-radius: var(--radius); background: var(--tint); font-size: 0.85rem; }
.usage-title { font-size: 0.78rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.1em; color: var(--muted); margin: 0 0 10px; }
.usage-bar { width: 100%; height: 8px; border-radius: 999px; overflow: hidden; }
.u0 { fill: var(--u0); background: var(--u0); }
.u1 { fill: var(--u1); background: var(--u1); }
.u2 { fill: var(--u2); background: var(--u2); }
.u3 { fill: var(--u3); background: var(--u3); }
.usage-legend { list-style: none; margin: 12px 0 8px; padding: 0; display: grid; gap: 6px; }
.usage-legend li { display: flex; align-items: center; gap: 8px; }
.usage-legend b { margin-left: auto; font-weight: 600; font-variant-numeric: tabular-nums; }
.usage p { margin: 0; color: var(--muted); }
.dot { width: 10px; height: 10px; border-radius: 50%; flex: none; }
.side-foot { display: grid; gap: 2px; padding-top: 8px; border-top: 1px solid var(--line); }
.side-foot a { display: flex; align-items: center; gap: 12px; padding: 8px 12px; border-radius: 10px; color: var(--muted); font-size: 0.92rem; }
.side-foot a:hover { background: var(--tint); color: var(--ink); }
.app-main { min-width: 0; display: flex; flex-direction: column; }
.app-top { position: sticky; top: 0; z-index: 30; display: flex; align-items: center; gap: 12px; min-height: 66px; padding: 0 28px; background: rgba(255, 255, 255, 0.9); backdrop-filter: saturate(1.4) blur(12px); border-bottom: 1px solid var(--line); }
.menu-btn { display: none; }
.find { flex: 1; min-width: 0; max-width: 620px; display: flex; align-items: center; gap: 10px; height: 44px; padding: 0 12px; border: 1px solid var(--line); border-radius: 12px; background: var(--surface); transition: border-color var(--speed) var(--ease), box-shadow var(--speed) var(--ease); }
.find .icon { color: var(--muted); width: 18px; height: 18px; }
.find input { flex: 1; min-width: 0; border: 0; outline: 0; background: transparent; min-height: 0; padding: 0; height: 100%; box-shadow: none; }
.find input::-webkit-search-cancel-button { cursor: pointer; }
.find:focus-within { border-color: var(--primary); box-shadow: 0 0 0 4px var(--ring); }
.top-upload { margin-left: auto; }
.account { position: relative; }
.account > summary { list-style: none; cursor: pointer; border-radius: 50%; }
.account > summary::-webkit-details-marker { display: none; }
.account-panel { position: absolute; right: 0; top: 52px; width: 260px; padding: 16px; background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius); box-shadow: var(--shadow-lg); font-size: 0.92rem; }
.account-panel p { color: var(--muted); margin: 6px 0 10px; }
.avatar { display: inline-grid; place-items: center; width: 30px; height: 30px; border-radius: 50%; font-size: 0.74rem; font-weight: 700; color: #ffffff; flex: none; border: 2px solid var(--surface); }
.avatar.me { width: 38px; height: 38px; background: var(--primary); color: var(--on-primary); font-size: 0.9rem; }
.t0 { background: #2f6f8f; } .t1 { background: #8a4f7d; } .t2 { background: #3b7d4f; } .t3 { background: #9a5b2e; } .t4 { background: #5a5fa8; }
.demo-strip { display: flex; align-items: center; gap: 10px; margin: 0; padding: 9px 28px; background: var(--tint); border-bottom: 1px solid var(--line); color: var(--ink); font-size: 0.86rem; }
.demo-strip .icon { color: var(--primary); width: 18px; height: 18px; }
.app-content { width: 100%; max-width: 1440px; padding: 28px 28px 72px; }
.page-top { display: flex; flex-wrap: wrap; align-items: flex-end; justify-content: space-between; gap: 16px; margin-bottom: 24px; }
.page-top h1 { font-size: clamp(1.6rem, 2.6vw, 2.2rem); margin-bottom: 6px; }
.page-top .lead { font-size: 1rem; margin: 0; }
.page-top .$crumbs { margin-bottom: 10px; }
.head-tools { display: flex; align-items: center; gap: 14px; }
.avatars { display: flex; }
.avatars .avatar + .avatar { margin-left: -8px; }

/* панель инструментов и файлы */
.toolbar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 12px; }
.chips { display: flex; flex-wrap: wrap; gap: 8px; }
.chip { display: inline-flex; align-items: center; gap: 7px; height: 38px; padding: 0 14px; border-radius: 999px; border: 1px solid var(--line); background: var(--surface); font-weight: 500; font-size: 0.92rem; transition: background var(--speed) var(--ease), color var(--speed) var(--ease), border-color var(--speed) var(--ease); }
.chip .icon { width: 17px; height: 17px; }
.chip span { font-size: 0.78rem; color: var(--muted); font-variant-numeric: tabular-nums; }
.chip:hover { border-color: var(--primary); }
.chip[aria-pressed="true"] { background: var(--ink); color: #ffffff; border-color: var(--ink); }
.chip[aria-pressed="true"] span { color: rgba(255, 255, 255, 0.75); }
.tools { display: flex; align-items: center; gap: 10px; }
.tool-label { font-size: 0.88rem; color: var(--muted); }
.tools select { width: auto; min-height: 38px; padding: 6px 36px 6px 12px; border-radius: 10px; appearance: none; background: var(--surface) url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%236b7280' stroke-width='2'%3E%3Cpath d='M6 9l6 6 6-6'/%3E%3C/svg%3E") no-repeat right 10px center / 16px; }
.seg { display: inline-flex; padding: 3px; border: 1px solid var(--line); border-radius: 11px; background: var(--surface); }
.seg button { display: grid; place-items: center; width: 34px; height: 32px; border: 0; border-radius: 8px; background: transparent; color: var(--muted); }
.seg button[aria-pressed="true"] { background: var(--tint); color: var(--primary); }
.result-count { font-size: 0.88rem; color: var(--muted); margin: 0 0 14px; }
.list-head { display: none; }
.$files { list-style: none; margin: 0; padding: 0; display: grid; grid-template-columns: repeat(auto-fill, minmax(208px, 1fr)); gap: 18px; }
.$file { position: relative; display: flex; flex-direction: column; min-width: 0; background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius); overflow: hidden; transition: box-shadow var(--speed) var(--ease), transform var(--speed) var(--ease), border-color var(--speed) var(--ease); }
.$file:hover { box-shadow: var(--shadow-md); transform: translateY(-2px); }
.$file.is-active { border-color: var(--primary); box-shadow: 0 0 0 3px var(--ring); }
.thumb { position: relative; display: block; aspect-ratio: 4 / 3; background: var(--tint); overflow: hidden; }
.thumb img { width: 100%; height: 100%; object-fit: cover; transition: transform 0.4s var(--ease); }
.$file:hover .thumb img { transform: scale(1.035); }
.k-video .thumb::after { content: ""; position: absolute; inset: 0; margin: auto; width: 42px; height: 42px; border-radius: 50%; background: rgba(255, 255, 255, 0.92) url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Cpath d='M9 6.5v11l9-5.5z' fill='%23111827'/%3E%3C/svg%3E") no-repeat center / 20px; box-shadow: var(--shadow-sm); }
.kind-badge { position: absolute; left: 8px; top: 8px; display: inline-flex; align-items: center; gap: 5px; padding: 3px 8px 3px 6px; border-radius: 999px; background: rgba(255, 255, 255, 0.94); color: var(--ink); font-size: 0.72rem; font-weight: 700; letter-spacing: 0.02em; box-shadow: var(--shadow-sm); }
.kind-badge .icon { width: 14px; height: 14px; color: var(--primary); }
.len-badge { position: absolute; right: 8px; bottom: 8px; padding: 2px 7px; border-radius: 6px; background: rgba(10, 14, 22, 0.78); color: #ffffff; font-size: 0.72rem; font-weight: 600; font-variant-numeric: tabular-nums; }
.file-body { display: flex; flex-direction: column; gap: 2px; padding: 11px 14px 13px; min-width: 0; }
.file-name { color: var(--ink); font-weight: 600; font-size: 0.95rem; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.file-name:hover { color: var(--primary); }
button.file-name { border: 0; background: none; padding: 0; text-align: left; font-family: inherit; }
.thumb.icon-thumb { display: grid; place-items: center; color: var(--primary); }
.thumb.icon-thumb .icon { width: 44px; height: 44px; }
.file-name::after { content: ""; position: absolute; inset: 0; z-index: 1; }
.file-meta { color: var(--muted); font-size: 0.8rem; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.col { display: none; }
.star-btn { position: absolute; right: 8px; top: 8px; z-index: 2; display: grid; place-items: center; width: 34px; height: 34px; border-radius: 50%; border: 0; background: rgba(255, 255, 255, 0.94); color: var(--ink); box-shadow: var(--shadow-sm); opacity: 0; transition: opacity var(--speed) var(--ease), color var(--speed) var(--ease); }
.star-btn .icon { width: 18px; height: 18px; }
.$file:hover .star-btn, .star-btn:focus-visible, .star-btn[aria-pressed="true"] { opacity: 1; }
.star-btn[aria-pressed="true"] { color: #d4a017; }
.local-flag { position: absolute; right: 8px; bottom: 8px; padding: 2px 8px; border-radius: 6px; background: var(--accent); color: var(--on-accent); font-size: 0.72rem; font-weight: 700; }
.remove-btn { position: absolute; right: 8px; top: 8px; z-index: 2; display: inline-flex; align-items: center; gap: 4px; padding: 4px 10px; border-radius: 999px; border: 0; background: rgba(255, 255, 255, 0.94); font-size: 0.78rem; font-weight: 600; box-shadow: var(--shadow-sm); }

/* вид списком */
.as-list .list-head { display: grid; grid-template-columns: minmax(0, 2.6fr) 1fr 0.8fr 0.9fr 1.3fr 44px; gap: 16px; padding: 0 16px 8px 82px; font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); font-weight: 700; }
.as-list .$files { display: block; border: 1px solid var(--line); border-radius: var(--radius); background: var(--surface); overflow: hidden; }
.as-list .$file { display: grid; grid-template-columns: 66px minmax(0, 1fr) 44px; align-items: center; border: 0; border-bottom: 1px solid var(--line); border-radius: 0; }
.as-list .$file:has(.remove-btn) { grid-template-columns: 66px minmax(0, 1fr) auto; }
.as-list .$file:last-child { border-bottom: 0; }
.as-list .$file:hover { transform: none; box-shadow: none; background: var(--bg); }
.as-list .thumb { width: 48px; height: 48px; aspect-ratio: auto; margin: 8px 0 8px 14px; border-radius: 8px; }
.as-list .k-video .thumb::after, .as-list .kind-badge, .as-list .len-badge, .as-list .local-flag { display: none; }
.as-list .remove-btn { position: static; margin-right: 12px; box-shadow: none; background: var(--tint); }
.as-list .file-body { display: grid; grid-template-columns: minmax(0, 2.6fr) 1fr 0.8fr 0.9fr 1.3fr; gap: 16px; align-items: center; padding: 10px 16px; }
.as-list .file-meta { display: none; }
.as-list .col { display: flex; align-items: center; gap: 8px; color: var(--muted); font-size: 0.88rem; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.as-list .col .avatar { width: 24px; height: 24px; font-size: 0.62rem; border: 0; }
.as-list .star-btn { position: static; opacity: 1; box-shadow: none; background: transparent; }
.empty { display: grid; justify-items: center; gap: 4px; text-align: center; padding: 64px 24px; border: 1px dashed var(--line); border-radius: var(--radius-lg); background: var(--surface); }
.empty .icon { width: 36px; height: 36px; color: var(--muted); margin-bottom: 8px; }
.empty h2 { font-size: 1.25rem; margin: 0; }
.empty p { color: var(--muted); }
.local { margin-bottom: 28px; padding: 20px; border-radius: var(--radius-lg); border: 1px dashed var(--accent); background: var(--surface); }
.local-head { display: flex; flex-wrap: wrap; align-items: baseline; gap: 4px 14px; margin-bottom: 14px; }
.local-head h2 { font-size: 1.15rem; margin: 0; }
.local-head p { margin: 0; color: var(--muted); font-size: 0.9rem; }

/* обзор */
.stats { list-style: none; margin: 0 0 28px; padding: 0; display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 16px; }
.stat a { display: grid; grid-template-columns: auto 1fr; grid-template-rows: auto auto; column-gap: 14px; align-items: center; padding: 18px; background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius); color: var(--ink); transition: box-shadow var(--speed) var(--ease), border-color var(--speed) var(--ease); }
.stat a:hover { box-shadow: var(--shadow-md); color: var(--ink); }
.stat .icon-badge { grid-row: span 2; margin: 0; }
.stat-n { font-family: var(--head); font-size: 1.6rem; font-weight: $head_weight; line-height: 1.1; }
.stat-l { font-weight: 600; font-size: 0.92rem; }
.stat-s { grid-column: 2; color: var(--muted); font-size: 0.82rem; }
.block-row { margin-bottom: 36px; }
.row-head { display: flex; align-items: baseline; justify-content: space-between; gap: 16px; margin-bottom: 14px; }
.row-head h2, .block-row > h2 { font-size: 1.2rem; margin: 0 0 14px; }
.row-head h2 { margin: 0; }
.quick-list { list-style: none; margin: 0; padding: 0; display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 14px; }
.quick { display: flex; align-items: center; gap: 14px; width: 100%; height: 100%; padding: 16px; text-align: left; background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius); color: var(--ink); transition: border-color var(--speed) var(--ease), box-shadow var(--speed) var(--ease); }
.quick:hover { border-color: var(--primary); color: var(--ink); box-shadow: var(--shadow-sm); }
.quick > .icon { width: 42px; height: 42px; padding: 10px; border-radius: 11px; background: var(--tint); color: var(--primary); }
.quick b { display: block; }
.quick small { color: var(--muted); }
.two-col { display: grid; grid-template-columns: minmax(0, 1.4fr) minmax(0, 1fr); gap: 28px; }
.activity { list-style: none; margin: 0; padding: 6px 18px; background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius); }
.activity li { display: flex; gap: 12px; align-items: flex-start; padding: 12px 0; border-bottom: 1px solid var(--line); }
.activity li:last-child { border-bottom: 0; }
.activity a { color: var(--ink); font-size: 0.92rem; }
.activity a:hover { color: var(--primary); }
.activity time { display: block; color: var(--muted); font-size: 0.8rem; }

/* коллекции */
.coll-grid { list-style: none; margin: 0; padding: 0; display: grid; grid-template-columns: repeat(auto-fill, minmax(280px, 1fr)); gap: 20px; }
.coll-grid.compact { grid-template-columns: repeat(2, minmax(0, 1fr)); }
.coll a { display: flex; flex-direction: column; height: 100%; background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius-lg); overflow: hidden; color: var(--ink); transition: box-shadow var(--speed) var(--ease), transform var(--speed) var(--ease); }
.coll a:hover { box-shadow: var(--shadow-md); transform: translateY(-2px); color: var(--ink); }
.mosaic { display: grid; gap: 3px; aspect-ratio: 16 / 10; background: var(--line); overflow: hidden; border-radius: 10px; }
.coll .mosaic { border-radius: 0; }
.mosaic img { width: 100%; height: 100%; object-fit: cover; background: var(--tint); }
.mosaic.n2, .mosaic.n3, .mosaic.n4 { grid-template-columns: 1fr 1fr; }
.mosaic.n3 img:first-child { grid-row: span 2; }
.mosaic.n4 { grid-template-rows: 1fr 1fr; }
.coll-body { display: flex; flex-direction: column; gap: 6px; padding: 16px 18px 18px; flex: 1; }
.coll-body h2, .coll-body h3 { font-size: 1.1rem; margin: 0; }
.coll-blurb { color: var(--muted); font-size: 0.9rem; flex: 1; }
.coll-meta { color: var(--muted); font-size: 0.82rem; }
.coll-body .avatars { margin-top: 6px; }

/* общий доступ */
.tabs { display: inline-flex; gap: 4px; padding: 4px; margin-bottom: 18px; border-radius: 12px; background: var(--tint); }
.tabs button { display: inline-flex; align-items: center; gap: 8px; height: 38px; padding: 0 16px; border: 0; border-radius: 9px; background: transparent; font-weight: 600; color: var(--muted); }
.tabs button span { font-size: 0.78rem; padding: 1px 7px; border-radius: 999px; background: rgba(0, 0, 0, 0.06); }
.tabs button[aria-selected="true"] { background: var(--surface); color: var(--ink); box-shadow: var(--shadow-sm); }
.tab-panel { margin-bottom: 28px; }
.share-table { width: 100%; border-collapse: collapse; background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius); overflow: hidden; }
.share-table th { text-align: left; font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); padding: 12px 16px; border-bottom: 1px solid var(--line); background: var(--bg); }
.share-table td { padding: 10px 16px; border-bottom: 1px solid var(--line); font-size: 0.92rem; vertical-align: middle; }
.share-table td:not(:first-child) { color: var(--muted); }
.share-table td .avatar { margin-right: 8px; vertical-align: middle; }
.share-table td .icon { display: inline-block; vertical-align: -4px; margin-right: 6px; width: 18px; height: 18px; }
.share-table tr:last-child td { border-bottom: 0; }
.share-name { display: flex; align-items: center; gap: 12px; color: var(--ink); }
.share-name img { width: 52px; height: 40px; object-fit: cover; border-radius: 8px; background: var(--tint); }
.share-name small { display: block; color: var(--muted); font-size: 0.8rem; }

/* страница файла */
.file-layout { display: grid; grid-template-columns: minmax(0, 1fr) 340px; gap: 28px; align-items: start; margin-bottom: 36px; }
.file-stage { display: grid; place-items: center; min-height: 360px; padding: 24px; border-radius: var(--radius-lg); background: #0e131c; }
.file-stage img, .file-stage video { max-height: 70vh; width: auto; border-radius: 8px; }
.file-stage.k-photo img { width: 100%; height: auto; object-fit: contain; }
.file-stage.k-video video { width: 100%; height: auto; background: #000000; }
.file-stage.k-doc { background: var(--tint); }
.audio-stage { width: 100%; max-width: 640px; display: grid; gap: 16px; }
.audio-stage img { width: 100%; border-radius: 12px; }
.audio-stage audio { width: 100%; }
.text-stage { width: 100%; max-width: 720px; margin: 0; padding: 32px; background: #ffffff; color: #1f2933; border-radius: 10px; font-family: var(--mono); font-size: 0.88rem; line-height: 1.7; white-space: pre-wrap; box-shadow: var(--shadow-md); }
.page-stage { margin: 0; display: grid; gap: 10px; justify-items: center; }
.page-stage img { max-height: 70vh; width: auto; box-shadow: var(--shadow-lg); border-radius: 4px; background: #ffffff; }
.page-stage figcaption { color: var(--muted); font-size: 0.85rem; }
.file-side { position: sticky; top: 96px; display: grid; gap: 20px; padding: 20px; background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius-lg); }
.side-actions { display: flex; gap: 8px; }
.side-actions .$button { flex: 1; padding: 0 14px; }
.facts { margin: 0; display: grid; gap: 0; }
.facts div { display: grid; grid-template-columns: 112px minmax(0, 1fr); gap: 12px; padding: 9px 0; border-bottom: 1px solid var(--line); font-size: 0.9rem; }
.facts div:last-child { border-bottom: 0; }
.facts dt { color: var(--muted); }
.facts dd { margin: 0; overflow-wrap: anywhere; }

/* панель сведений */
.$panel { position: fixed; z-index: 45; top: 0; right: 0; bottom: 0; width: min(400px, 100vw); display: flex; flex-direction: column; gap: 16px; padding: 18px 20px 24px; overflow-y: auto; background: var(--surface); border-left: 1px solid var(--line); box-shadow: var(--shadow-lg); animation: panel-in 0.22s var(--ease); }
.$panel:focus { outline: none; }
.$panel > * { flex-shrink: 0; }
.panel-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
.panel-head h2 { font-size: 1.1rem; margin: 0; overflow-wrap: anywhere; }
.panel-preview { display: grid; place-items: center; min-height: 180px; border-radius: var(--radius); background: var(--tint); overflow: hidden; }
.panel-preview img { width: 100%; max-height: 300px; object-fit: contain; }
.panel-preview video, .panel-preview audio { width: 100%; }
.panel-preview .audio-wrap { width: 100%; display: grid; gap: 8px; padding: 12px; }
.panel-preview pre { margin: 0; width: 100%; max-height: 260px; overflow: auto; padding: 16px; background: #ffffff; font-family: var(--mono); font-size: 0.78rem; white-space: pre-wrap; }
.panel-actions { display: flex; flex-wrap: wrap; gap: 8px; }
.panel-actions .$button { flex: 1 1 auto; padding: 0 14px; }
.panel-link { display: inline-flex; align-items: center; gap: 6px; font-weight: 600; }
.panel-link .icon { width: 18px; height: 18px; }

/* окна */
dialog { border: 0; padding: 0; color: var(--ink); background: var(--surface); border-radius: var(--radius-lg); box-shadow: var(--shadow-lg); max-width: calc(100vw - 32px); max-height: calc(100vh - 32px); }
dialog::backdrop { background: rgba(8, 12, 20, 0.55); backdrop-filter: blur(2px); }
dialog[open] { animation: rise 0.2s var(--ease); }
.modal { width: 520px; padding: 22px 24px 24px; }
.modal.wide { width: 640px; }
.modal-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 6px; }
.modal-head h2 { font-size: 1.25rem; margin: 0; }
.modal-sub { color: var(--muted); margin: 0 0 16px; overflow-wrap: anywhere; }
.copy-row { display: flex; gap: 8px; margin-bottom: 18px; }
.copy-row input { flex: 1; min-width: 0; font-family: var(--mono); font-size: 0.85rem; background: var(--bg); }
.share-settings { display: grid; gap: 10px; padding: 16px; border-radius: var(--radius); background: var(--bg); border: 1px solid var(--line); }
.share-settings select { background: var(--surface); }
.check { display: flex; align-items: center; gap: 10px; color: var(--muted); }
.check input { width: 18px; height: 18px; accent-color: var(--primary); }
.modal-note { display: flex; gap: 10px; align-items: flex-start; margin: 14px 0 0; font-size: 0.88rem; color: var(--muted); }
.modal-note .icon { color: var(--primary); width: 18px; height: 18px; margin-top: 2px; }
.modal-foot { display: flex; justify-content: flex-end; gap: 8px; margin-top: 20px; }
.demo-banner { display: flex; gap: 10px; align-items: flex-start; margin: 10px 0 16px; padding: 12px 14px; border-radius: 12px; background: var(--tint); font-size: 0.9rem; }
.demo-banner .icon { color: var(--primary); margin-top: 1px; }
.drop { display: grid; justify-items: center; gap: 8px; padding: 28px 20px; border: 2px dashed var(--line); border-radius: var(--radius-lg); text-align: center; transition: border-color var(--speed) var(--ease), background var(--speed) var(--ease); }
.drop > .icon { width: 34px; height: 34px; color: var(--primary); }
.drop p { margin: 0; font-weight: 600; }
.drop small { color: var(--muted); }
.drop-or { color: var(--muted); font-size: 0.85rem; }
.drop label { cursor: pointer; }
.drop:focus-within { border-color: var(--primary); }
.drop.is-over, body.is-dragging .drop { border-color: var(--primary); background: var(--tint); }
.up-list { list-style: none; margin: 16px 0 0; padding: 0; display: grid; gap: 10px; max-height: 320px; overflow-y: auto; }
.up-row { display: grid; grid-template-columns: 52px minmax(0, 1fr) auto; gap: 12px; align-items: center; padding: 10px; border: 1px solid var(--line); border-radius: 12px; }
.up-thumb { width: 52px; height: 52px; border-radius: 9px; background: var(--tint); display: grid; place-items: center; overflow: hidden; color: var(--primary); }
.up-thumb img { width: 100%; height: 100%; object-fit: cover; }
.up-name { font-weight: 600; font-size: 0.92rem; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.up-status { font-size: 0.82rem; color: var(--muted); }
.up-row.is-error .up-status { color: #b42318; }
.up-row.is-ready .up-status { color: #146c43; }
.bar-track { height: 6px; margin-top: 6px; border-radius: 999px; background: var(--tint); overflow: hidden; }
.bar-fill { height: 100%; width: 0; background: var(--primary); border-radius: inherit; transition: width 0.25s var(--ease); }
.up-row .icon-btn { width: 34px; height: 34px; }

/* просмотр */
.viewer { width: min(1180px, calc(100vw - 32px)); height: min(820px, calc(100vh - 32px)); background: #0b0f17; color: #ffffff; display: grid; grid-template-rows: auto 1fr; overflow: hidden; }
.viewer:not([open]) { display: none; }
.viewer-top { display: flex; align-items: center; gap: 8px; padding: 12px 14px 12px 20px; border-bottom: 1px solid rgba(255, 255, 255, 0.08); }
.viewer-name { flex: 1; min-width: 0; }
.viewer-name h2 { color: #ffffff; font-size: 1rem; margin: 0; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.viewer-name p { margin: 0; color: rgba(255, 255, 255, 0.65); font-size: 0.82rem; }
.viewer .icon-btn { color: #ffffff; }
.viewer .icon-btn:hover { background: rgba(255, 255, 255, 0.1); color: #ffffff; }
.viewer-stage { position: relative; display: grid; place-items: center; min-height: 0; padding: 20px 72px; overflow: auto; }
.viewer-stage img, .viewer-stage video { max-width: 100%; max-height: 100%; object-fit: contain; border-radius: 6px; }
.viewer-stage video { background: #000000; width: 100%; }
.viewer-stage .audio-wrap { width: min(720px, 100%); display: grid; gap: 16px; }
.viewer-stage .audio-wrap img { width: 100%; border-radius: 12px; }
.viewer-stage audio { width: 100%; }
.viewer-stage pre { margin: 0; width: min(760px, 100%); padding: 32px; background: #ffffff; color: #1f2933; border-radius: 8px; font-family: var(--mono); font-size: 0.88rem; line-height: 1.7; white-space: pre-wrap; }
.viewer-stage .page-img { background: #ffffff; box-shadow: var(--shadow-lg); }
.viewer-msg { color: rgba(255, 255, 255, 0.75); text-align: center; max-width: 46ch; }
.viewer-nav { position: absolute; top: 50%; transform: translateY(-50%); display: grid; place-items: center; width: 46px; height: 46px; border-radius: 50%; border: 0; background: rgba(255, 255, 255, 0.12); color: #ffffff; }
.viewer-nav:hover { background: rgba(255, 255, 255, 0.22); }
.viewer-nav.prev { left: 14px; }
.viewer-nav.next { right: 14px; }
.spinner { width: 36px; height: 36px; border-radius: 50%; border: 3px solid rgba(255, 255, 255, 0.2); border-top-color: #ffffff; animation: spin 0.9s linear infinite; }
.panel-preview .spinner { border-color: var(--line); border-top-color: var(--primary); }

/* уведомления и затемнение */
.toasts { position: fixed; left: 50%; bottom: 24px; transform: translateX(-50%); z-index: 70; display: grid; gap: 8px; width: max-content; max-width: calc(100vw - 32px); }
.toast { display: flex; align-items: center; gap: 12px; padding: 12px 12px 12px 16px; border-radius: 12px; background: #111827; color: #ffffff; box-shadow: var(--shadow-lg); font-size: 0.92rem; animation: rise 0.2s var(--ease); }
.toast button { border: 0; background: transparent; color: rgba(255, 255, 255, 0.7); padding: 4px; border-radius: 6px; }
.toast button:hover { color: #ffffff; }
.toast :focus-visible { outline-color: #ffffff; }
.toast .icon { width: 18px; height: 18px; }
.scrim { position: fixed; inset: 0; z-index: 39; background: rgba(8, 12, 20, 0.45); }

@keyframes rise { from { transform: translateY(10px); } to { transform: none; } }
@keyframes panel-in { from { transform: translateX(28px); } to { transform: none; } }
@keyframes spin { to { transform: rotate(360deg); } }
@keyframes blink { 50% { opacity: 0; } }

/* планшеты и телефоны */
@media (max-width: 1180px) {
  .type-grid, .points, .principles { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .stats { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .two-col { grid-template-columns: minmax(0, 1fr); }
}
@media (max-width: 1024px) {
  .app-shell { grid-template-columns: minmax(0, 1fr); }
  .$sidebar { position: fixed; z-index: 40; left: 0; top: 0; bottom: 0; width: min(300px, 86vw); transform: translateX(-100%); visibility: hidden; transition: transform 0.25s var(--ease), visibility 0s linear 0.25s; box-shadow: var(--shadow-lg); }
  .$sidebar.is-open { transform: none; visibility: visible; transition: transform 0.25s var(--ease), visibility 0s; }
  .side-close, .menu-btn { display: inline-grid; }
  .file-layout { grid-template-columns: minmax(0, 1fr); }
  .file-side { position: static; }
}
@media (max-width: 960px) {
  .$nav, .signin, .bar-cta { display: none; }
  .$menu { display: block; }
  .hero-grid, .split, .about-grid, .office, .contact-layout, .help-layout { grid-template-columns: minmax(0, 1fr); gap: 40px; }
  .split.flip .split-copy { order: 0; }
  .help-aside { position: static; }
  .steps, .plans { grid-template-columns: minmax(0, 1fr); }
  .plans { max-width: 520px; }
  .foot-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .cta-band, .cta-card { flex-direction: column; align-items: flex-start; }
  .auth { grid-template-columns: minmax(0, 1fr); min-height: 0; }
  .auth-art { padding: 48px 24px; }
}
@media (max-width: 720px) {
  .$section { padding: 64px 0; }
  .$hero { padding: 48px 0 56px; }
  .mock-body { grid-template-columns: minmax(0, 1fr); }
  .mock-side { display: none; }
  .mock-card { display: none; }
  .quick-list, .coll-grid.compact { grid-template-columns: minmax(0, 1fr); }
  .app-top { padding: 0 14px; gap: 8px; }
  .find kbd { display: none; }
  .top-upload span { position: absolute; width: 1px; height: 1px; margin: -1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }
  .top-upload { padding: 0 12px; }
  .demo-strip { padding: 9px 16px; }
  .app-content { padding: 20px 16px 64px; }
  .toolbar { flex-direction: column; flex-wrap: nowrap; align-items: stretch; }
  .chips { flex-wrap: nowrap; overflow-x: auto; max-width: 100%; padding-bottom: 4px; scrollbar-width: none; }
  .chip { flex: none; }
  .tools { justify-content: space-between; }
  .tools select { flex: 1; min-width: 0; }
  .$files { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
  .file-body { padding: 9px 11px 11px; }
  .star-btn { opacity: 1; }
  .as-list .list-head { display: none; }
  .as-list .file-body { grid-template-columns: minmax(0, 1fr); }
  .as-list .col { display: none; }
  .as-list .file-meta { display: block; }
  .share-table thead { display: none; }
  .share-table, .share-table tbody, .share-table tr, .share-table td { display: block; width: 100%; }
  .share-table tr { padding: 10px 0; border-bottom: 1px solid var(--line); }
  .share-table td { border: 0; padding: 4px 14px; }
  .stats { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }
  .file-stage { min-height: 0; padding: 12px; }
  .stat a { padding: 14px; column-gap: 10px; }
  .stat .icon-badge { width: 38px; height: 38px; }
  .viewer { width: 100vw; height: 100vh; max-width: 100vw; max-height: 100vh; border-radius: 0; }
  .viewer-stage { padding: 12px; }
  .viewer-nav { top: auto; bottom: 14px; transform: none; }
  .modal, .modal.wide { width: calc(100vw - 24px); padding: 18px; }
  .copy-row { flex-direction: column; }
  .$panel { width: 100vw; border-left: 0; }
  .facts div { grid-template-columns: 100px minmax(0, 1fr); }
  .foot-grid { grid-template-columns: minmax(0, 1fr); gap: 28px; }
  .form-card { padding: 22px; }
  .formats .$wrap { flex-direction: column; align-items: flex-start; }
}
@media (max-width: 420px) {
  .type-grid, .points, .principles { grid-template-columns: minmax(0, 1fr); }
  .actions .$button { width: 100%; }
}
@media (hover: none) {
  .star-btn { opacity: 1; }
}
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after { animation-duration: 0.01ms !important; animation-iteration-count: 1 !important; transition-duration: 0.01ms !important; scroll-behavior: auto !important; }
}
""")


# Сценарий сайта. Ни одного сетевого вызова и ни одной записи в хранилище:
# поиск, фильтры, просмотр и «загрузка» работают только с тем, что уже есть на
# странице, и с файлами, которые пользователь сам выбрал (они читаются в
# браузере и никуда не уходят).
SCRIPT = """\
/* __BANNER__ */
(function () {
  "use strict";
  var __DOC__ = document;
  var html = __DOC__.documentElement;
  html.className += " __FLAG__";
  var lang = html.lang || "en";
  var T = {};
  var holder = __DOC__.getElementById("ui-text");
  if (holder) { try { T = JSON.parse(holder.textContent); } catch (error) { T = {}; } }

  function icon(name) {
    return '<svg class="icon" aria-hidden="true" focusable="false"><use href="' + (T.sprite || "") + "#" + name + '"/></svg>';
  }
  function kindIcon(kind) { return icon(kind === "photo" || kind === "video" || kind === "audio" ? kind : "doc"); }
  function esc(value) {
    return String(value === undefined || value === null ? "" : value).replace(/[&<>"']/g, function (char) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[char];
    });
  }

  /* панель сведений и окна строятся здесь, из строк интерфейса */
  function buildUi() {
    if (!holder) { return; }
    var B = (T.classes && T.classes.button) || "button";
    var P = (T.classes && T.classes.panel) || "inspector";
    var button = function (style, attrs, name, label) {
      return '<button class="' + B + " " + style + '" type="button" ' + attrs + ">" + icon(name) + "<span>" + esc(label) + "</span></button>";
    };
    var close = function (label, attrs) {
      return '<button class="icon-btn" type="button" ' + attrs + ' aria-label="' + esc(label) + '">' + icon("close") + "</button>";
    };
    var check = function (label, checked) {
      return '<label class="check"><input type="checkbox" disabled' + (checked ? " checked" : "") + "> " + esc(label) + "</label>";
    };
    var toasts = '<div class="toasts" data-dialog-toasts aria-live="polite"></div>';
    var html =
      '<aside class="' + P + '" data-panel aria-labelledby="panel-title" hidden tabindex="-1">' +
      '<div class="panel-head"><h2 id="panel-title" data-panel-title>' + esc(T.details) + "</h2>" + close(T.details_close, "data-panel-close") + "</div>" +
      '<div class="panel-preview" data-panel-preview></div>' +
      '<div class="panel-actions">' + button("primary", 'data-action="preview"', "eye", T.preview_open) +
      '<a class="' + B + ' outline" data-action="download" href="#" download>' + icon("download") + "<span>" + esc(T.download) + "</span></a>" +
      button("outline", 'data-action="share"', "share", T.share) +
      '<button class="icon-btn star-toggle" type="button" data-action="star" aria-pressed="false" aria-label="' + esc(T.star) + '">' + icon("star") + "</button></div>" +
      '<dl class="facts" data-panel-facts></dl>' +
      '<a class="panel-link" data-action="page" href="#">' + esc(T.file_page) + icon("arrow") + "</a></aside>" +
      '<dialog class="viewer" data-viewer aria-labelledby="viewer-title"><div class="viewer-top"><div class="viewer-name">' +
      '<h2 id="viewer-title" data-viewer-title></h2><p data-viewer-meta></p></div>' +
      '<a class="icon-btn" data-viewer-download href="#" download aria-label="' + esc(T.download) + '">' + icon("download") + "</a>" +
      close(T.preview_close, "data-viewer-close") + "</div>" +
      '<div class="viewer-stage" data-viewer-stage></div>' +
      '<button class="viewer-nav prev" type="button" data-viewer-prev aria-label="' + esc(T.preview_prev) + '">' + icon("left") + "</button>" +
      '<button class="viewer-nav next" type="button" data-viewer-next aria-label="' + esc(T.preview_next) + '">' + icon("right") + "</button>" + toasts + "</dialog>" +
      '<dialog class="modal" data-share aria-labelledby="share-title"><div class="modal-head"><h2 id="share-title" data-share-heading>' + esc(T.share_title) + "</h2>" +
      close(T.share_done, "data-close") + '</div><p class="modal-sub" data-share-name></p>' +
      '<label class="field-label" for="share-url" data-share-link>' + esc(T.share_link) + "</label>" +
      '<div class="copy-row"><input id="share-url" type="text" readonly data-share-url>' + button("primary", "data-share-copy", "link", T.share_copy) + "</div>" +
      '<div class="share-settings"><label class="field-label" for="share-access">' + esc(T.share_access) + "</label>" +
      '<select id="share-access" disabled><option>' + esc(T.share_anyone) + "</option><option>" + esc(T.share_invited) + "</option></select>" +
      check(T.share_download, true) + check(T.share_expiry, false) + check(T.share_password, false) + "</div>" +
      '<p class="modal-note">' + icon("lock") + "<span data-share-note>" + esc(T.share_note) + "</span></p>" +
      '<div class="modal-foot"><button class="' + B + ' outline" type="button" data-close><span>' + esc(T.share_done) + "</span></button></div>" + toasts + "</dialog>" +
      '<dialog class="modal wide" data-upload aria-labelledby="upload-title"><div class="modal-head"><h2 id="upload-title">' + esc(T.upload_title) + "</h2>" +
      close(T.upload_done, "data-close") + "</div>" +
      '<p class="demo-banner" role="note">' + icon("shield") + "<span>" + esc(T.upload_demo) + "</span></p>" +
      '<div class="drop" data-drop>' + icon("upload") + "<p>" + esc(T.upload_drop) + '</p><span class="drop-or">' + esc(T.upload_or) + "</span>" +
      '<label class="' + B + ' primary" for="upload-input">' + esc(T.upload_choose) + "</label>" +
      '<input class="visually-hidden" id="upload-input" type="file" multiple data-upload-input accept="image/*,video/*,audio/*,application/pdf,text/plain,.pdf,.txt">' +
      "<small>" + esc(T.upload_limits) + "</small></div>" +
      '<ul class="up-list" data-upload-list></ul>' +
      '<div class="modal-foot"><button class="' + B + ' outline" type="button" data-close><span>' + esc(T.upload_done) + "</span></button></div>" + toasts + "</dialog>";
    var box = __DOC__.createElement("div");
    box.innerHTML = html;
    while (box.firstChild) { __DOC__.body.appendChild(box.firstChild); }
  }
  buildUi();

  function one(selector, context) { return (context || __DOC__).querySelector(selector); }
  function all(selector, context) { return Array.prototype.slice.call((context || __DOC__).querySelectorAll(selector)); }
  function on(target, type, handler, options) { if (target) { target.addEventListener(type, handler, options || false); } }
  function make(tag, cls, text) {
    var node = __DOC__.createElement(tag);
    if (cls) { node.className = cls; }
    if (text !== undefined && text !== null) { node.textContent = text; }
    return node;
  }
  function plural(count, forms) {
    if (!forms) { return String(count); }
    var word;
    if (lang === "ru") {
      var last = count % 10, tens = count % 100;
      word = last === 1 && tens !== 11 ? forms[0] : (last >= 2 && last <= 4 && (tens < 12 || tens > 14) ? forms[1] : forms[2]);
    } else {
      word = count === 1 ? forms[0] : forms[1];
    }
    return count + " " + word;
  }
  function size(bytes) {
    var units = T.units || ["bytes", "KB", "MB", "GB"];
    if (bytes < 1024) { return bytes + " " + units[0]; }
    var value = bytes / 1024, unit = 1;
    while (value >= 1024 && unit < 3) { value /= 1024; unit += 1; }
    var text = value < 10 ? value.toFixed(1) : value.toFixed(0);
    if (lang === "ru") { text = text.replace(".", ","); }
    return text + " " + units[unit];
  }
  function shortDate(stamp) {
    var date = new Date(stamp);
    var months = T.months || [];
    return date.getDate() + " " + (months[date.getMonth()] || "");
  }
  function typing(target) {
    var tag = (target && target.tagName || "").toLowerCase();
    return tag === "input" || tag === "textarea" || tag === "select" || (target && target.isContentEditable);
  }
  function openDialog(dialog) {
    if (!dialog) { return; }
    if (typeof dialog.showModal === "function") { if (!dialog.open) { dialog.showModal(); } }
    else { dialog.setAttribute("open", ""); }
  }
  function closeDialog(dialog) {
    if (!dialog) { return; }
    if (typeof dialog.close === "function") { dialog.close(); } else { dialog.removeAttribute("open"); }
  }

  /* уведомления: при открытом окне они живут в нём, иначе их закроет фон окна */
  var pageToasts = one("[data-toasts]");
  function toast(message) {
    var toastBox = one("dialog[open] [data-dialog-toasts]") || pageToasts;
    if (!toastBox || !message) { return; }
    var item = make("div", "toast");
    item.appendChild(make("span", "", message));
    var button = make("button");
    button.type = "button";
    button.setAttribute("aria-label", T.toast_close || "Dismiss");
    button.innerHTML = icon("close");
    var remove = function () { if (item.parentNode) { item.parentNode.removeChild(item); } };
    on(button, "click", remove);
    item.appendChild(button);
    toastBox.appendChild(item);
    while (toastBox.children.length > 3) { toastBox.removeChild(toastBox.firstChild); }
    setTimeout(remove, 4500);
  }

  /* формы: только проверка в браузере */
  function message(form, ok) {
    var box = form.querySelector("[data-msg]");
    if (!box) { return; }
    box.hidden = false;
    box.className = "form-msg" + (ok ? " ok" : "");
    box.textContent = form.getAttribute(ok ? "data-done" : "data-check") || "";
  }
  function note(input, text) {
    var spot = input.parentNode.querySelector(".field-error");
    if (text) { input.setAttribute("aria-invalid", "true"); } else { input.removeAttribute("aria-invalid"); }
    if (spot) { spot.textContent = text || ""; }
  }
  var mail = /^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$/;
  function check(form) {
    var good = true;
    all("input, textarea", form).forEach(function (field) {
      note(field, "");
      if (field.hasAttribute("data-required") && !field.value.trim()) {
        note(field, field.getAttribute("data-msg-required")); good = false; return;
      }
      if (field.type === "email" && field.value && !mail.test(field.value)) {
        note(field, field.getAttribute("data-msg-email")); good = false;
      }
    });
    return good;
  }
  all("form[data-form]").forEach(function (form) {
    on(form, "submit", function (event) {
      event.preventDefault();
      var ok = check(form);
      message(form, ok);
      if (ok) { all("input[type=password]", form).forEach(function (field) { field.value = ""; }); }
    });
  });

  /* меню */
  var menus = all("details[data-menu]");
  on(__DOC__, "click", function (event) {
    menus.forEach(function (menu) { if (menu.open && !menu.contains(event.target)) { menu.open = false; } });
  });

  /* боковая панель на узком экране */
  var sidebar = one("[data-sidebar]"), scrim = one("[data-scrim]"), opener = one("[data-sidebar-open]");
  var narrow = window.matchMedia ? window.matchMedia("(max-width: 1024px)") : null;
  /* закрытое меню за краем экрана выпадает из порядка Tab сразу, не дожидаясь
     конца анимации */
  function syncSidebar() {
    if (sidebar) { sidebar.inert = !!(narrow && narrow.matches) && !sidebar.classList.contains("is-open"); }
  }
  function setSidebar(open) {
    if (!sidebar) { return; }
    sidebar.classList.toggle("is-open", open);
    syncSidebar();
    if (scrim) { scrim.hidden = !open; }
    if (opener) { opener.setAttribute("aria-expanded", open ? "true" : "false"); }
    if (open) {
      var first = sidebar.querySelector(".side-link");
      if (first) { first.focus(); }
    } else if (opener && sidebar.contains(__DOC__.activeElement)) {
      opener.focus();
    }
  }
  syncSidebar();
  if (narrow) {
    var widen = function () {
      if (!narrow.matches && sidebar && sidebar.classList.contains("is-open")) {
        sidebar.classList.remove("is-open");
        if (opener) { opener.setAttribute("aria-expanded", "false"); }
        if (scrim && !(panel && !panel.hidden)) { scrim.hidden = true; }
      }
      syncSidebar();
    };
    if (narrow.addEventListener) { narrow.addEventListener("change", widen); } else if (narrow.addListener) { narrow.addListener(widen); }
  }
  on(opener, "click", function () { setSidebar(true); });
  on(one("[data-sidebar-close]"), "click", function () { setSidebar(false); });
  on(scrim, "click", function () { setSidebar(false); closePanel(); });

  /* сведения о файлах */
  function expand(raw) {
    if (!raw) { return null; }
    return {
      kind: raw.k, title: raw.t, name: raw.n, fmt: raw.f, src: raw.s, thumb: raw.h, poster: raw.k === "video" ? raw.h : "",
      page: raw.p, url: raw.p ? window.location.origin + raw.p : "", meta: raw.m, excerpt: raw.e || "",
      facts: (raw.x || []).map(function (pair) { return [(T.labels || [])[pair[0]] || "", pair[1]]; })
    };
  }
  function info(card) {
    if (!card) { return null; }
    if (card._info === undefined) {
      try { card._info = expand(JSON.parse(card.getAttribute("data-info") || "null")); } catch (error) { card._info = null; }
    }
    return card._info;
  }

  /* медиатеки на странице */
  var libraries = [];
  function Library(box) {
    var list = one("[data-files]", box);
    var cards = list ? all("[data-file]", list) : [];
    var state = { q: "", kind: "", starred: false, sort: "date-desc", view: "grid" };
    var count = one("[data-count]", box), empty = one("[data-empty]", box);
    var compare = {
      "date-desc": function (a, b) { return b.getAttribute("data-date") - a.getAttribute("data-date"); },
      "date-asc": function (a, b) { return a.getAttribute("data-date") - b.getAttribute("data-date"); },
      "name-asc": function (a, b) { return a.getAttribute("data-title").localeCompare(b.getAttribute("data-title"), lang); },
      "name-desc": function (a, b) { return b.getAttribute("data-title").localeCompare(a.getAttribute("data-title"), lang); },
      "size-desc": function (a, b) { return b.getAttribute("data-size") - a.getAttribute("data-size"); },
      "size-asc": function (a, b) { return a.getAttribute("data-size") - b.getAttribute("data-size"); },
      "kind": function (a, b) {
        var order = "photo video audio doc";
        return order.indexOf(a.getAttribute("data-kind")) - order.indexOf(b.getAttribute("data-kind")) ||
               b.getAttribute("data-date") - a.getAttribute("data-date");
      }
    };
    function apply() {
      if (!list) { return; }
      var terms = state.q.toLowerCase().split(/\\s+/).filter(Boolean);
      var sorted = cards.slice().sort(compare[state.sort] || compare["date-desc"]);
      var shown = 0;
      /* карточки переставляются, только если порядок изменился: перенос узла
         сбрасывает фокус, и звёздочка, нажатая с клавиатуры, теряла бы его */
      var placed = all("[data-file]", list);
      var moved = sorted.some(function (card, index) { return placed[index] !== card; });
      var focused = __DOC__.activeElement;
      sorted.forEach(function (card) {
        var haystack = card.getAttribute("data-search") || "";
        var ok = (!state.kind || card.getAttribute("data-kind") === state.kind) &&
                 (!state.starred || card.getAttribute("data-starred") === "1") &&
                 terms.every(function (term) { return haystack.indexOf(term) !== -1; });
        card.hidden = !ok;
        if (ok) { shown += 1; }
        if (moved) { list.appendChild(card); }
      });
      if (focused && focused !== __DOC__.activeElement && list.contains(focused) && focused.focus) { focused.focus(); }
      if (count) { count.textContent = plural(shown, T.count_forms); }
      if (empty) { empty.hidden = shown !== 0; }
      if (list) { list.hidden = shown === 0; }
    }
    function pressFilters() {
      all("[data-filter]", box).forEach(function (chip) {
        chip.setAttribute("aria-pressed", chip.getAttribute("data-filter") === state.kind ? "true" : "false");
      });
      var starChip = one("[data-star-filter]", box);
      if (starChip) { starChip.setAttribute("aria-pressed", state.starred ? "true" : "false"); }
    }
    all("[data-filter]", box).forEach(function (chip) {
      on(chip, "click", function () { state.kind = chip.getAttribute("data-filter"); pressFilters(); apply(); });
    });
    on(one("[data-star-filter]", box), "click", function () { state.starred = !state.starred; pressFilters(); apply(); });
    var sorter = one("[data-sort]", box);
    on(sorter, "change", function () { state.sort = sorter.value; apply(); });
    if (sorter && sorter.value && sorter.value !== state.sort) { state.sort = sorter.value; apply(); }
    all("[data-view]", box).forEach(function (button) {
      on(button, "click", function () {
        state.view = button.getAttribute("data-view");
        box.classList.toggle("as-list", state.view === "list");
        all("[data-view]", box).forEach(function (other) {
          other.setAttribute("aria-pressed", other === button ? "true" : "false");
        });
      });
    });
    on(one("[data-clear]", box), "click", function () {
      state.q = ""; state.kind = ""; state.starred = false;
      if (search) { search.value = ""; }
      if (window.history && history.replaceState && window.location.hash) {
        history.replaceState(null, "", window.location.pathname);
      }
      pressFilters(); apply();
      if (search) { search.focus(); }
    });
    return {
      box: box,
      main: box.hasAttribute("data-kind-page"),
      apply: apply,
      query: function (value) { state.q = value || ""; apply(); },
      starred: function (value) { state.starred = value; pressFilters(); apply(); },
      visible: function () { return cards.filter(function (card) { return !card.hidden; }); }
    };
  }
  all("[data-library]").forEach(function (box) { libraries.push(Library(box)); });
  var main = libraries.filter(function (library) { return library.main; })[0] || null;

  /* поиск */
  var search = one("[data-search]");
  if (search) {
    on(search, "input", function () {
      if (main) {
        main.query(search.value);
        if (window.history && history.replaceState) {
          history.replaceState(null, "", search.value ? "#q=" + encodeURIComponent(search.value) : window.location.pathname);
        }
      }
    });
    on(search, "keydown", function (event) {
      if (event.key === "Enter" && !main && search.value.trim()) {
        window.location.href = search.getAttribute("data-target") + "#q=" + encodeURIComponent(search.value.trim());
      }
    });
  }

  /* панель сведений */
  var panel = one("[data-panel]");
  var current = null, returnTo = null;
  function renderPreview(box, data) {
    box.textContent = "";
    var fail = function () { box.textContent = ""; box.appendChild(make("p", "viewer-msg", data.local ? T.local_gone : T.preview_error)); };
    if (data.kind === "photo") {
      var image = make("img"); image.alt = data.title; image.src = data.src;
      on(image, "error", fail);
      box.appendChild(image);
    } else if (data.kind === "video") {
      var video = make("video"); video.controls = true; video.preload = "metadata"; video.playsInline = true;
      if (data.poster) { video.poster = data.poster; }
      on(video, "error", fail);
      video.src = data.src;
      box.appendChild(video);
    } else if (data.kind === "audio") {
      var wrap = make("div", "audio-wrap");
      if (data.thumb) { var wave = make("img"); wave.alt = ""; wave.src = data.thumb; wrap.appendChild(wave); }
      var audio = make("audio"); audio.controls = true; audio.preload = "metadata";
      on(audio, "error", fail);
      audio.src = data.src;
      wrap.appendChild(audio);
      box.appendChild(wrap);
    } else if (data.excerpt) {
      box.appendChild(make("pre", "", data.excerpt));
    } else if (data.thumb && !data.local) {
      var page = make("img", "page-img"); page.alt = data.title; page.src = data.thumb;
      box.appendChild(page);
    } else {
      box.appendChild(make("p", "viewer-msg", T.preview_none));
    }
  }
  function stopMedia(box) {
    if (!box) { return; }
    all("video, audio", box).forEach(function (media) { try { media.pause(); } catch (error) { return; } });
  }
  function syncStar(button, starred, title) {
    if (!button) { return; }
    button.setAttribute("aria-pressed", starred ? "true" : "false");
    var label = starred ? T.unstar : T.star;
    if (label) { button.setAttribute("aria-label", title ? label + ": " + title : label); }
  }
  function openPanel(card) {
    var data = info(card);
    if (!data || !panel) { return; }
    if (current) { current.classList.remove("is-active"); }
    current = card;
    card.classList.add("is-active");
    one("[data-panel-title]", panel).textContent = data.title;
    stopMedia(one("[data-panel-preview]", panel));
    renderPreview(one("[data-panel-preview]", panel), data);
    var facts = one("[data-panel-facts]", panel);
    facts.textContent = "";
    (data.facts || []).forEach(function (pair) {
      var row = make("div");
      row.appendChild(make("dt", "", pair[0]));
      row.appendChild(make("dd", "", pair[1]));
      facts.appendChild(row);
    });
    var download = one('[data-action="download"]', panel);
    download.hidden = !!data.local;
    download.href = data.src;
    download.setAttribute("download", data.name);
    var page = one('[data-action="page"]', panel);
    page.hidden = !data.page;
    if (data.page) { page.href = data.page; }
    one('[data-action="share"]', panel).hidden = !!data.local;
    one('[data-action="preview"]', panel).hidden = !!data.noPreview;
    syncStar(one('[data-action="star"]', panel), card.getAttribute("data-starred") === "1", "");
    one('[data-action="star"]', panel).hidden = !!data.local;
    if (panel.hidden) { returnTo = __DOC__.activeElement; }
    panel.hidden = false;
    if (scrim && window.matchMedia && window.matchMedia("(max-width: 720px)").matches) { scrim.hidden = false; }
    panel.focus();
  }
  function closePanel() {
    if (!panel || panel.hidden) { return; }
    stopMedia(one("[data-panel-preview]", panel));
    one("[data-panel-preview]", panel).textContent = "";
    panel.hidden = true;
    if (scrim && !(sidebar && sidebar.classList.contains("is-open"))) { scrim.hidden = true; }
    if (current) { current.classList.remove("is-active"); }
    current = null;
    if (returnTo && returnTo.focus && __DOC__.contains(returnTo)) { returnTo.focus(); }
  }
  on(one("[data-panel-close]", panel), "click", closePanel);

  /* избранное: до ухода со страницы */
  function setStar(key, starred) {
    all('[data-file][data-key="' + key + '"]').forEach(function (card) {
      card.setAttribute("data-starred", starred ? "1" : "0");
      var data = info(card);
      syncStar(card.querySelector("[data-star]"), starred, card.classList.contains("file-side") ? "" : (data ? data.title : ""));
    });
    if (current && current.getAttribute("data-key") === key) { syncStar(one('[data-action="star"]', panel), starred, ""); }
    libraries.forEach(function (library) { library.apply(); });
  }
  function toggleStar(card) {
    var starred = card.getAttribute("data-starred") !== "1";
    setStar(card.getAttribute("data-key"), starred);
    toast(starred ? T.toast_starred : T.toast_unstarred);
  }

  /* просмотр */
  var viewer = one("[data-viewer]");
  var stage = one("[data-viewer-stage]", viewer);
  var queue = [], position = 0, viewerReturn = null;
  function showViewer() {
    var data = info(queue[position]);
    if (!data) { return; }
    stopMedia(stage);
    one("[data-viewer-title]", viewer).textContent = data.title;
    one("[data-viewer-meta]", viewer).textContent = data.meta || "";
    var link = one("[data-viewer-download]", viewer);
    link.hidden = !!data.local;
    link.href = data.src;
    link.setAttribute("download", data.name);
    renderPreview(stage, data);
    var many = queue.length > 1;
    one("[data-viewer-prev]", viewer).hidden = !many;
    one("[data-viewer-next]", viewer).hidden = !many;
  }
  function openViewer(card) {
    if (!viewer) { return; }
    stopMedia(panel && one("[data-panel-preview]", panel));
    var holderList = card.parentNode;
    queue = holderList ? all("[data-file]", holderList).filter(function (item) { return !item.hidden; }) : [card];
    if (queue.indexOf(card) < 0) { queue = [card]; }
    position = queue.indexOf(card);
    viewerReturn = __DOC__.activeElement;
    showViewer();
    openDialog(viewer);
  }
  function step(delta) {
    if (queue.length < 2) { return; }
    position = (position + delta + queue.length) % queue.length;
    showViewer();
  }
  on(one("[data-viewer-prev]", viewer), "click", function () { step(-1); });
  on(one("[data-viewer-next]", viewer), "click", function () { step(1); });
  on(one("[data-viewer-close]", viewer), "click", function () { closeDialog(viewer); });
  on(viewer, "close", function () {
    stopMedia(stage);
    stage.textContent = "";
    if (viewerReturn && viewerReturn.focus && __DOC__.contains(viewerReturn)) { viewerReturn.focus(); }
  });
  on(viewer, "keydown", function (event) {
    /* стрелки на самом плеере перематывают запись, а не листают файлы */
    var tag = (event.target && event.target.tagName || "").toLowerCase();
    if (typing(event.target) || tag === "video" || tag === "audio") { return; }
    if (event.key === "ArrowLeft") { step(-1); }
    if (event.key === "ArrowRight") { step(1); }
  });

  /* поделиться */
  var share = one("[data-share]");
  var shareUrl = one("[data-share-url]", share);
  function openShare(url, label, collection) {
    if (!share) { return; }
    var suffix = collection ? "_collection" : "";
    one("[data-share-heading]", share).textContent = T["share_title" + suffix] || T.share_title;
    one("[data-share-link]", share).textContent = T["share_link" + suffix] || T.share_link;
    one("[data-share-note]", share).textContent = T["share_note" + suffix] || T.share_note;
    one("[data-share-name]", share).textContent = label || "";
    shareUrl.value = url;
    openDialog(share);
    shareUrl.focus();
    shareUrl.select();
  }
  on(one("[data-share-copy]", share), "click", function () {
    var failed = function () { shareUrl.focus(); shareUrl.select(); toast(T.share_copy_failed); };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(shareUrl.value).then(function () { toast(T.share_copied); }, failed);
    } else {
      failed();
    }
  });
  all("dialog [data-close]").forEach(function (button) {
    on(button, "click", function () { closeDialog(button.closest("dialog")); });
  });

  /* «загрузка»: демонстрация без сервера */
  var upload = one("[data-upload]");
  var picker = one("[data-upload-input]", upload);
  var rows = one("[data-upload-list]", upload);
  var drop = one("[data-drop]", upload);
  var localSection = one("[data-local]"), localList = one("[data-local-list]");
  var LIMIT = 20, MAX = 2 * 1024 * 1024 * 1024, serial = 0, urls = [];
  function kindOf(file) {
    var type = (file.type || "").toLowerCase(), name = (file.name || "").toLowerCase();
    if (type.indexOf("image/") === 0) { return "photo"; }
    if (type.indexOf("video/") === 0) { return "video"; }
    if (type.indexOf("audio/") === 0) { return "audio"; }
    if (type === "application/pdf" || /\\.pdf$/.test(name)) { return "pdf"; }
    if (type.indexOf("text/") === 0 || /\\.(txt|md|csv|log)$/.test(name)) { return "text"; }
    return "";
  }
  function progress(row, share, text, state) {
    one(".bar-fill", row).style.width = Math.round(share * 100) + "%";
    one(".up-status", row).textContent = text;
    row.classList.remove("is-error", "is-ready");
    if (state) { row.classList.add(state); }
  }
  function localCard(entry) {
    if (!localList) { return; }
    var card = make("li", (localList.getAttribute("data-class") || "file") + " k-" + entry.kind);
    card.setAttribute("data-file", "");
    card.setAttribute("data-key", entry.key);
    card.setAttribute("data-kind", entry.kind);
    card.setAttribute("data-title", entry.title.toLowerCase());
    card.setAttribute("data-search", (entry.title + " " + entry.fmt).toLowerCase());
    card.setAttribute("data-size", String(entry.bytes));
    card.setAttribute("data-date", String(entry.date));
    card.setAttribute("data-starred", "0");
    card._info = entry;
    var thumb = make("div", "thumb");
    if (entry.thumb) { var image = make("img"); image.alt = ""; image.src = entry.thumb; thumb.appendChild(image); }
    else { thumb.innerHTML = kindIcon(entry.kind); thumb.classList.add("icon-thumb"); }
    var badge = make("span", "local-flag", T.local_badge);
    thumb.appendChild(badge);
    card.appendChild(thumb);
    var body = make("div", "file-body");
    var name = make("button", "file-name", entry.title);
    name.type = "button";
    name.setAttribute("data-open", "");
    body.appendChild(name);
    body.appendChild(make("span", "file-meta", entry.meta));
    card.appendChild(body);
    var remove = make("button", "remove-btn", T.local_remove);
    remove.type = "button";
    remove.setAttribute("aria-label", T.local_remove + ": " + entry.title);
    on(remove, "click", function () { forget(entry); });
    card.appendChild(remove);
    entry.card = card;
    localList.insertBefore(card, localList.firstChild);
    if (localSection) { localSection.hidden = false; }
  }
  /* «Убрать» или уход со страницы: файл забывается целиком - карточка, строка
     в окне загрузки и адрес blob: */
  var entries = [];
  function forget(entry) {
    var card = entry.card, focused = card && card.contains(__DOC__.activeElement);
    var next = card && (card.nextElementSibling || card.previousElementSibling);
    if (current && current === card) { closePanel(); }
    try { URL.revokeObjectURL(entry.src); } catch (error) { entry.src = ""; }
    if (card && card.parentNode) { card.parentNode.removeChild(card); }
    if (entry.row && entry.row.parentNode) { entry.row.parentNode.removeChild(entry.row); }
    entries = entries.filter(function (other) { return other !== entry; });
    if (localSection && localList && !localList.children.length) { localSection.hidden = true; }
    if (focused) {
      var target = (next && next.querySelector("[data-open]")) || one("[data-upload-open]");
      if (target) { target.focus(); }
    }
  }
  function finish(row, entry, previewable) {
    entry.row = row;
    entries.push(entry);
    if (!previewable) {
      entry.noPreview = true;
      progress(row, 1, T.upload_no_preview, "is-ready");
      localCard(entry);
      return;
    }
    progress(row, 1, T.upload_ready, "is-ready");
    var look = make("button", "icon-btn");
    look.type = "button";
    look.setAttribute("aria-label", T.preview_open + ": " + entry.title);
    look.innerHTML = icon("eye");
    var probe = make("span");
    probe._info = entry;
    on(look, "click", function () { queue = [probe]; position = 0; showViewer(); openDialog(viewer); });
    row.appendChild(look);
    if (entry.thumb) {
      var spot = one(".up-thumb", row);
      spot.textContent = "";
      var image = make("img"); image.alt = ""; image.src = entry.thumb; spot.appendChild(image);
    }
    localCard(entry);
  }
  function addFile(file, done) {
    var row = make("li", "up-row");
    var spot = make("div", "up-thumb");
    var kind = kindOf(file);
    spot.innerHTML = kindIcon(kind === "pdf" || kind === "text" || !kind ? "doc" : kind);
    row.appendChild(spot);
    var middle = make("div");
    middle.appendChild(make("div", "up-name", file.name));
    var status = make("div", "up-status", T.upload_waiting);
    status.setAttribute("aria-live", "polite");
    middle.appendChild(status);
    var track = make("div", "bar-track");
    track.appendChild(make("div", "bar-fill"));
    middle.appendChild(track);
    row.appendChild(middle);
    rows.appendChild(row);
    if (file.size > MAX) { progress(row, 1, T.upload_too_big, "is-error"); done(false); return; }
    if (!kind) { progress(row, 1, T.upload_unsupported, "is-error"); done(false); return; }
    progress(row, 0.15, T.upload_reading);
    serial += 1;
    var url = URL.createObjectURL(file);
    urls.push(url);
    var fmt = ((file.name.split(".").pop() || "") + "").toUpperCase().slice(0, 5) || "FILE";
    var stamp = file.lastModified || 0;
    var entry = {
      key: "local-" + serial, kind: kind === "pdf" || kind === "text" ? "doc" : kind, title: file.name, name: file.name,
      fmt: fmt, src: url, bytes: file.size, date: stamp, local: true,
      meta: fmt + " · " + size(file.size)
    };
    entry.facts = [[T.meta_type, T["type_" + entry.kind + "_one"] || ""], [T.meta_format, fmt],
                   [T.meta_size, size(file.size)]];
    if (stamp) { entry.facts.push([T.meta_modified, shortDate(stamp)]); }
    var broken = function () {
      try { URL.revokeObjectURL(url); } catch (error) { entry.src = ""; }
      progress(row, 1, T.upload_broken, "is-error"); done(false);
    };
    if (kind === "photo") {
      var image = make("img");
      on(image, "load", function () {
        entry.thumb = url;
        entry.facts.splice(3, 0, [T.meta_dimensions, image.naturalWidth + " × " + image.naturalHeight]);
        finish(row, entry, true); done(true);
      });
      on(image, "error", broken);
      progress(row, 0.55, T.upload_preparing);
      image.src = url;
    } else if (kind === "video" || kind === "audio") {
      var media = make(kind === "video" ? "video" : "audio");
      media.preload = "metadata";
      media.muted = true;
      on(media, "error", broken);
      on(media, "loadedmetadata", function () {
        if (isFinite(media.duration)) {
          entry.facts.splice(3, 0, [T.meta_duration, (T.duration_seconds || "{n} s").replace("{n}", String(Math.round(media.duration)))]);
        }
        if (kind === "video" && media.videoWidth) {
          entry.facts.splice(3, 0, [T.meta_dimensions, media.videoWidth + " × " + media.videoHeight]);
          progress(row, 0.75, T.upload_preparing);
          on(media, "seeked", function () {
            try {
              var canvas = make("canvas");
              canvas.width = 320; canvas.height = Math.max(1, Math.round(320 * media.videoHeight / media.videoWidth));
              canvas.getContext("2d").drawImage(media, 0, 0, canvas.width, canvas.height);
              entry.thumb = canvas.toDataURL("image/jpeg", 0.8);
            } catch (error) { entry.thumb = ""; }
            finish(row, entry, true); done(true);
          }, { once: true });
          media.currentTime = Math.min(1, (media.duration || 0) / 3);
        } else {
          finish(row, entry, true); done(true);
        }
      });
      progress(row, 0.45, T.upload_preparing);
      media.src = url;
    } else if (kind === "text") {
      var reader = new FileReader();
      on(reader, "progress", function (event) {
        if (event.lengthComputable) { progress(row, 0.15 + 0.7 * event.loaded / event.total, T.upload_reading); }
      });
      on(reader, "load", function () { entry.excerpt = String(reader.result || "").slice(0, 4000); finish(row, entry, true); done(true); });
      on(reader, "error", broken);
      reader.readAsText(file.slice(0, 65536));
    } else {
      /* PDF: показать его здесь нечем (политика CSP не пускает blob: во
         фреймы), поэтому он только числится в списке и не обещает просмотр */
      finish(row, entry, false); done(false);
    }
  }
  function addFiles(list) {
    var files = Array.prototype.slice.call(list || []);
    if (!files.length) { return; }
    if (files.length > LIMIT) { toast(T.upload_too_many); files = files.slice(0, LIMIT); }
    var left = files.length, good = 0;
    files.forEach(function (file) {
      addFile(file, function (ok) {
        if (ok) { good += 1; }
        left -= 1;
        if (!left && good) { toast(localList ? T.upload_toast : T.upload_toast_here); }
      });
    });
  }
  on(picker, "change", function () { addFiles(picker.files); picker.value = ""; });
  if (drop) {
    on(drop, "dragover", function (event) { event.preventDefault(); drop.classList.add("is-over"); });
    on(drop, "dragleave", function () { drop.classList.remove("is-over"); });
    on(drop, "drop", function (event) {
      event.preventDefault();
      drop.classList.remove("is-over");
      if (event.dataTransfer) { addFiles(event.dataTransfer.files); }
    });
  }
  if (upload) {
    on(__DOC__, "dragover", function (event) {
      if (event.dataTransfer && Array.prototype.indexOf.call(event.dataTransfer.types || [], "Files") >= 0) {
        event.preventDefault();
        if (!upload.open) { openDialog(upload); }
      }
    });
    on(__DOC__, "drop", function (event) { if (!drop || !drop.contains(event.target)) { event.preventDefault(); } });
  }
  on(window, "pagehide", function () { urls.forEach(function (url) { try { URL.revokeObjectURL(url); } catch (error) { return; } }); });
  /* страница, восстановленная кнопкой «Назад», уже без файлов: так и обещано
     в подписи раздела «На этом устройстве» */
  on(window, "pageshow", function (event) {
    if (!event.persisted) { return; }
    entries.slice().forEach(forget);
    if (rows) { rows.textContent = ""; }
    urls = [];
  });

  /* щелчки */
  on(__DOC__, "click", function (event) {
    var target = event.target;
    if (!target.closest) { return; }
    var star = target.closest("[data-star]");
    if (star) {
      var starred = star.closest("[data-file]");
      if (starred) { event.preventDefault(); toggleStar(starred); }
      return;
    }
    var open = target.closest("[data-open]");
    if (open && panel && !event.ctrlKey && !event.metaKey && !event.shiftKey && !event.altKey && event.button === 0) {
      var card = open.closest("[data-file]");
      if (card) { event.preventDefault(); openPanel(card); }
      return;
    }
    var act = target.closest("[data-action]");
    if (act) {
      var name = act.getAttribute("data-action");
      var holderCard = panel && panel.contains(act) ? current : act.closest("[data-file]");
      var data = info(holderCard);
      if (!data) { return; }
      if (name === "preview") { openViewer(holderCard); }
      if (name === "share") { openShare(data.url, data.title); }
      if (name === "star") { toggleStar(holderCard); }
      return;
    }
    var page = target.closest("[data-share-page]");
    if (page) { openShare(window.location.origin + page.getAttribute("data-share-page"), page.getAttribute("data-share-label"), true); return; }
    if (target.closest("[data-upload-open]")) { setSidebar(false); openDialog(upload); }
  });

  /* вкладки */
  var tabs = one("[data-tabs]");
  if (tabs) {
    var tabButtons = all('[role="tab"]', tabs);
    var select = function (button, focus) {
      tabButtons.forEach(function (other) {
        var active = other === button;
        other.setAttribute("aria-selected", active ? "true" : "false");
        other.tabIndex = active ? 0 : -1;
        var target = __DOC__.getElementById(other.getAttribute("aria-controls"));
        if (target) { target.hidden = !active; }
      });
      if (focus) { button.focus(); }
    };
    tabButtons.forEach(function (button, index) {
      on(button, "click", function () { select(button, false); });
      on(button, "keydown", function (event) {
        if (event.key === "ArrowRight" || event.key === "ArrowLeft") {
          var next = (index + (event.key === "ArrowRight" ? 1 : -1) + tabButtons.length) % tabButtons.length;
          select(tabButtons[next], true);
        }
      });
    });
    select(tabButtons[0], false);
  }

  /* справка */
  var helpSearch = one("[data-help-search]");
  if (helpSearch) {
    on(helpSearch, "input", function () {
      var terms = helpSearch.value.toLowerCase().split(/\\s+/).filter(Boolean);
      var shown = 0;
      all("[data-faq-group]").forEach(function (group) {
        var visible = 0;
        all("[data-faq]", group).forEach(function (item) {
          var text = item.textContent.toLowerCase();
          var ok = terms.every(function (term) { return text.indexOf(term) !== -1; });
          item.hidden = !ok;
          item.open = ok && terms.length > 0;
          if (ok) { visible += 1; }
        });
        group.hidden = visible === 0;
        shown += visible;
      });
      var empty = one("[data-help-empty]");
      if (empty) { empty.hidden = shown !== 0; }
    });
  }

  /* клавиши */
  on(__DOC__, "keydown", function (event) {
    if (event.key === "/" && search && !typing(event.target) && !event.ctrlKey && !event.metaKey) {
      event.preventDefault();
      search.focus();
      return;
    }
    if (event.key === "Escape") {
      /* Esc в открытом окне закрывает только это окно */
      if (one("dialog[open]")) { return; }
      menus.forEach(function (menu) { menu.open = false; });
      if (panel && !panel.hidden) { closePanel(); return; }
      if (sidebar && sidebar.classList.contains("is-open")) { setSidebar(false); }
    }
  });

  /* состояние из адреса: при загрузке и при переходе по ссылке на этой же
     странице (пункт «Избранное» в боковом меню медиатеки) */
  function fromHash() {
    var hash = window.location.hash.replace(/^#/, "");
    if (!main || !hash) { return; }
    hash.split("&").forEach(function (part) {
      var pair = part.split("=");
      var value = "";
      try { value = decodeURIComponent(pair[1] || ""); } catch (error) { value = ""; }
      if (pair[0] === "q" && value) { if (search) { search.value = value; } main.query(value); }
      if (pair[0] === "starred") { main.starred(true); }
      if (pair[0] === "file" && value) {
        var card = one('[data-file][data-key="' + value.replace(/[^a-z0-9-]/g, "") + '"]', main.box);
        if (card) { openPanel(card); }
      }
    });
  }
  fromHash();
  on(window, "hashchange", function () {
    if (sidebar && sidebar.classList.contains("is-open")) { setSidebar(false); }
    fromHash();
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
               rounded: bool, level: int = 9) -> bytes:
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
        chunk(b"IDAT", zlib.compress(b"".join(rows), level)),
        chunk(b"IEND", b""),
    ))


def emblem_ico(motif: str, ground: str, mark: str, accent: str, level: int = 9) -> bytes:
    image = emblem_png(motif, ground, mark, accent, 32, 3, True, level)
    return struct.pack("<HHH", 0, 1, 1) + struct.pack("<BBBBHHII", 32, 32, 0, 0, 1, 32, len(image), 22) + image


def icon_files(motif: str, ground: str, accent: str) -> tuple[bytes, bytes]:
    """favicon.ico и apple-touch-icon.png. Если в сжатых байтах случайно сложилось
    слово из SUSPICIOUS, файл сжимается с другим уровнем: картинка та же."""
    found = []
    for build in (lambda level: emblem_ico(motif, ground, "#ffffff", accent, level),
                  lambda level: emblem_png(motif, ground, "#ffffff", accent, 180, 2, False, level)):
        for level in (9, 8, 7, 6, 5, 4, 3, 2, 1):
            data = build(level)
            if not SUSPICIOUS.search(data):
                break
        found.append(data)
    return found[0], found[1]



# --- модель сайта -----------------------------------------------------------

KINDS = ("photo", "video", "audio", "doc")


@dataclass(frozen=True)
class Urls:
    app: str
    library: str
    collections: str
    shared: str
    files: str
    help: str
    about: str
    contact: str
    signin: str
    privacy: str
    terms: str
    assets: str
    media: str
    kinds: tuple[str, str, str, str]
    style: str
    script: str
    social: str
    icons: str
    folders: bool

    def top_level(self) -> tuple[str, ...]:
        return (self.app, self.help, self.about, self.contact, self.signin, self.privacy, self.terms,
                self.assets, self.media)

    def page(self, *parts: str) -> str:
        """Адрес страницы: каталог с index.html либо файл .html."""
        joined = "/".join(parts)
        return f"/{joined}/" if self.folders else f"/{joined}.html"

    def file(self, address: str) -> str:
        """Путь файла внутри корня сайта для адреса страницы."""
        if address.endswith("/"):
            return address.lstrip("/") + "index.html"
        return address.lstrip("/")


FIXED_FILES = ("index.html", "404.html", "robots.txt", "favicon.ico", "favicon.svg", "apple-touch-icon.png")


def conflicts(path: str, reserved: tuple[str, ...]) -> bool:
    """Nginx отдаёт Xray всё, что начинается с пути XHTTP: сайту туда нельзя."""
    return any(("/" + path).startswith(prefix) for prefix in reserved)


def pick_urls(config: Config, attempt: int) -> Urls:
    rng = Rng(config.seed, "urls", attempt)
    return Urls(
        app=rng.choice(("app", "workspace", "dashboard", "my", "studio")),
        library=rng.choice(("library", "files", "all-files", "media")),
        collections=rng.choice(("collections", "projects", "boards")),
        shared=rng.choice(("shared", "sharing", "links")),
        files=rng.choice(("file", "item", "view")),
        help=rng.choice(("help", "support", "help-centre")),
        about=rng.choice(("about", "company", "about-us")),
        contact=rng.choice(("contact", "contacts", "get-in-touch")),
        signin=rng.choice(("signin", "login", "sign-in")),
        privacy=rng.choice(("privacy", "privacy-policy", "data-protection")),
        terms=rng.choice(("terms", "terms-of-use", "legal")),
        assets=rng.choice(("assets", "static", "res", "build")),
        media=rng.choice(("samples", "sample-files", "demo-files", "content")),
        kinds=(rng.choice(("photos", "images", "pictures")), rng.choice(("video", "videos", "clips")),
               rng.choice(("audio", "sound", "music")), rng.choice(("documents", "docs", "papers"))),
        style=rng.choice(("site", "main", "style", "screen")),
        script=rng.choice(("app", "site", "main", "ui")),
        social=rng.choice(("social", "share", "card", "cover")),
        icons=rng.choice(("icons", "sprite", "symbols", "glyphs")),
        folders=rng.chance(0.6),
    )


# --- облик ------------------------------------------------------------------


@dataclass(frozen=True)
class Skin:
    names: dict
    values: dict
    flag: str
    palette: str
    emblem: str
    hero_align: str
    flip: bool


def pick_skin(config: Config) -> Skin:
    rng = Rng(config.seed, "skin")
    names = {role: rng.choice(options) for role, options in CLASS_NAMES.items()}
    palette, primary, accent = rng.choice(PALETTES)
    head, body, weight, spacing = rng.choice(FONT_PAIRS)
    radius = rng.choice((10, 12, 14))
    values = palette_tokens(primary, accent)
    values.update(
        font_head=head, font_body=body, head_weight=weight, head_spacing=spacing,
        radius=radius, radius_lg=radius + 6, btn_radius=rng.choice((999, 10, 12)),
    )
    values.update(names)
    return Skin(
        names=names, values=values, flag=rng.choice(("js", "has-js", "ready")), palette=palette,
        emblem=rng.choice(tuple(EMBLEMS)), hero_align="left" if rng.chance(0.75) else "center",
        flip=rng.chance(0.5),
    )


@dataclass
class Collection:
    key: str
    title: str
    blurb: str
    wants: tuple
    items: list = field(default_factory=list)
    owner: str = ""
    members: list = field(default_factory=list)
    moment: dt.datetime | None = None


# Дата-заглушка до того, как план медиатеки расставит настоящие даты.
UNSET = dt.datetime(2000, 1, 1)


@dataclass
class Item:
    key: str
    kind: str
    title: str
    stem: str
    fmt: str
    mime: str
    moment: dt.datetime
    owner: str
    tags: list
    starred: bool = False
    collection: Collection | None = None
    data: bytes = b""
    thumb: bytes = b""
    seconds: float = 0.0
    width: int = 0
    height: int = 0
    pages: int = 0
    lines: int = 0
    rate: int = 0
    fps: int = 0
    excerpt: str = ""
    source: str = ""     # ключ сюжета, ролика, звука или документа
    digest: str = ""     # начало хеша файла и превью: часть адреса, как у CSS и JS
    thumb_digest: str = ""
    clip: object = None  # сцена ролика (для проверки декодированием)
    samples: list = field(default_factory=list)   # отсчёты звука

    @property
    def name(self) -> str:
        return f"{self.stem}.{self.fmt.lower()}"


def stamp(moment: dt.datetime) -> int:
    return int(moment.replace(tzinfo=UTC).timestamp())


# Видео, звук и картинка для соцсетей не зависят от языка сайта, а собираются
# дольше всего остального. Пока процесс жив, готовые байты переиспользуются:
# тесты собирают один и тот же сайт на двух языках много раз.
_MEDIA_CACHE: dict = {}


def cached(key: tuple, factory):
    if key not in _MEDIA_CACHE:
        if len(_MEDIA_CACHE) > 256:
            _MEDIA_CACHE.pop(next(iter(_MEDIA_CACHE)))
        _MEDIA_CACHE[key] = factory()
    return _MEDIA_CACHE[key]


def waveform_svg(samples: list[int], title: str, line: str, ground: str) -> bytes:
    """Волна звука по настоящим отсчётам: 72 столбика от пика каждого отрезка."""
    count = 72
    width, height = 800, 600
    step = max(1, len(samples) // count)
    peaks = [max(abs(value) for value in samples[index * step:(index + 1) * step] or [0]) for index in range(count)]
    top = max(1, max(peaks))
    bar = width * 0.8 / count
    left = width * 0.1
    parts = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}" '
        f'role="img" aria-label="{esc(title)}">',
        f"<title>{esc(title)}</title>",
        f'<rect width="{width}" height="{height}" fill="{ground}"/>',
    ]
    for index, peak in enumerate(peaks):
        tall = max(6.0, (peak / top) * height * 0.56)
        x = left + index * bar
        parts.append(
            f'<rect x="{num(x + bar * 0.18)}" y="{num(height / 2 - tall / 2)}" width="{num(bar * 0.64)}" '
            f'height="{num(tall)}" rx="{num(bar * 0.32)}" fill="{line}"/>'
        )
    parts.append("</svg>")
    return ("\n".join(parts) + "\n").encode("utf-8")


def text_page_svg(lines: list[str], title: str) -> bytes:
    """Превью текстового файла: первая страница моноширинным шрифтом."""
    parts = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 595 842" width="595" height="842" role="img" '
        f'aria-label="{esc(title)}">',
        f"<title>{esc(title)}</title>",
        '<rect width="595" height="842" fill="#ffffff"/>',
    ]
    for index, line in enumerate(lines[:34]):
        weight = ' font-weight="700"' if index == 0 else ""
        parts.append(
            f'<text x="48" y="{70 + index * 21}" font-family="Menlo, Consolas, monospace" font-size="14" '
            f'fill="#1f2933"{weight}>{esc(line[:62])}</text>'
        )
    parts.append("</svg>")
    return ("\n".join(parts) + "\n").encode("utf-8")


def emblem_items(motif: str, x: float, y: float, size: float, mark: str, accent: str) -> list[tuple]:
    """Эмблема как многоугольники: для PDF и растра (у них нет готовых кругов)."""
    colors = {1: mark, 2: accent}
    items: list[tuple] = []

    def at(point: tuple[float, float]) -> tuple[float, float]:
        return x + point[0] * size, y + point[1] * size

    def stroke(a: tuple[float, float], b: tuple[float, float], width: float, color: str) -> None:
        (ax, ay), (bx, by) = at(a), at(b)
        length = math.sqrt((bx - ax) ** 2 + (by - ay) ** 2) or 1.0
        nx, ny = -(by - ay) / length * width * size / 2, (bx - ax) / length * width * size / 2
        items.append(("poly", [(ax + nx, ay + ny), (bx + nx, by + ny), (bx - nx, by - ny), (ax - nx, ay - ny)],
                      color))
        for cx, cy in ((ax, ay), (bx, by)):
            items.append(("poly", ellipse_points(cx, cy, width * size / 2, width * size / 2, 16), color))

    for shape in EMBLEMS[motif]:
        kind, color = shape[0], colors[shape[-1]]
        if kind == "poly":
            items.append(("poly", [at(point) for point in shape[1]], color))
        elif kind == "disc":
            cx, cy = at(shape[1])
            items.append(("poly", ellipse_points(cx, cy, shape[2] * size, shape[2] * size, 40), color))
        elif kind == "ring":
            cx, cy = at(shape[1])
            outer = ellipse_points(cx, cy, shape[3] * size, shape[3] * size, 48)
            inner = ellipse_points(cx, cy, shape[2] * size, shape[2] * size, 48)
            items.append(("poly", outer + [outer[0]] + [inner[0]] + inner[::-1] + [inner[0]], color))
        elif kind == "half":
            cx, cy = at(shape[1])
            items.append(("poly", ellipse_points(cx, cy, shape[2] * size, shape[2] * size, 32, PI, TAU), color))
        elif kind == "bar":
            stroke(shape[1], shape[2], shape[3], color)
        else:
            for a, b in _rays(shape):
                stroke(a, b, shape[5], color)
    return items


def raster_items(canvas: Canvas, items: list[tuple]) -> None:
    for item in items:
        canvas.polygon(item[1], item[2])


class Site:
    def __init__(self, config: Config) -> None:
        self.config = config
        self.en = config.language == "en"
        self.lang = config.language
        self.text = TEXT[config.language]
        rng = Rng(config.seed, "site")
        root, suffix = rng.choice(BRAND_ROOTS), rng.choice(BRAND_SUFFIXES)
        self.wordmark = (config.title, "") if config.title else (root, suffix)
        self.title = config.title or f"{root} {suffix}"
        self.eyebrow = rng.choice(self.text["eyebrows"])
        self.hero_title, hero_lead = rng.choice(self.text["heroes"])
        self.hero_lead = hero_lead.format(brand=self.title)
        self.skin = pick_skin(config)
        self.people = list(PEOPLE[self.lang])
        Rng(config.seed, "people").shuffle(self.people)
        self.contacts = self.make_contacts(Rng(config.seed, "contacts"))
        self.items, self.collections = self.plan()
        self.newest = max(item.moment for item in self.items)
        self.oldest = min(item.moment for item in self.items)
        self.founded = self.oldest - dt.timedelta(days=rng.randint(3, 12), minutes=rng.randint(0, 600))
        self.year = self.founded.year - rng.randint(2, 6)
        self.urls = self.choose_urls()
        self.files: dict[str, tuple[bytes, int]] = {}
        self.style_url = self.script_url = self.social_url = self.sprite_url = ""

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
            address = rng.choice(RU_CITIES)
            phone = ""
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

    def size_text(self, size: int) -> str:
        units = self.text["size_units"]
        if size < 1024:
            return f"{size} {units[0]}"
        value, unit = size / 1024, 1
        while value >= 1024 and unit < 3:
            value /= 1024
            unit += 1
        number = f"{value:.1f}" if value < 10 else f"{value:.0f}"
        return f"{number if self.en else number.replace('.', ',')} {units[unit]}"

    def bytes_text(self, size: int) -> str:
        grouped = f"{size:,}" if self.en else f"{size:,}".replace(",", " ")
        return self.text["meta_bytes"].format(n=grouped)

    def short_date(self, moment: dt.datetime) -> str:
        return f"{moment.day} {self.text['months'][moment.month - 1]}"

    def long_date(self, moment: dt.datetime) -> str:
        return f"{moment.day} {self.text['months_long'][moment.month - 1]} {moment.year}"

    @staticmethod
    def clock(seconds: float) -> str:
        whole = int(round(seconds))
        return f"{whole // 60}:{whole % 60:02d}"

    def seconds_text(self, seconds: float) -> str:
        number = f"{seconds:.1f}"
        return self.text["duration_seconds"].format(n=number if self.en else number.replace(".", ","))

    def kind_name(self, kind: str, single: bool = False) -> str:
        return self.text[f"type_{kind}{'_one' if single else ''}"]

    def owner_name(self, owner: str) -> str:
        return self.text["you"] if owner == "you" else owner

    # -- план медиатеки ------------------------------------------------------

    def plan(self) -> tuple[list[Item], list[Collection]]:
        rng = Rng(self.config.seed, "library")
        index = 0 if self.en else 1
        items: list[Item] = []
        for motif in rng.sample(list(PHOTO_TITLES), rng.randint(9, 11)):
            mood = Rng(self.config.seed, "photo-mood", motif).choice(MOTIF_MOODS[motif])
            title_en, title_ru, stem = PHOTO_TITLES[motif]
            word = MOOD_WORDS[mood]
            title = f"{(title_en, title_ru)[index]}, {word[index]}"
            items.append(Item(key=f"{stem}-{mood}", kind="photo", title=title, stem=f"{stem}-{mood}", fmt="SVG",
                              mime="image/svg+xml", moment=UNSET, owner="you", tags=[], source=motif))
        for key, (title_en, title_ru, stem) in CLIP_TITLES.items():
            items.append(Item(key=stem, kind="video", title=(title_en, title_ru)[index], stem=stem, fmt="MP4",
                              mime="video/mp4", moment=UNSET, owner="you", tags=[], source=key))
        for key, (title_en, title_ru, stem) in SOUND_TITLES.items():
            items.append(Item(key=stem, kind="audio", title=(title_en, title_ru)[index], stem=stem, fmt="FLAC",
                              mime="audio/flac", moment=UNSET, owner="you", tags=[], source=key))
        for key, (title_en, title_ru, stem) in DOC_TITLES.items():
            text_file = key in ("notes", "checklist")
            items.append(Item(key=stem, kind="doc", title=(title_en, title_ru)[index], stem=stem,
                              fmt="TXT" if text_file else "PDF",
                              mime="text/plain" if text_file else "application/pdf", moment=UNSET, owner="you",
                              tags=[], source=key))
        rng.shuffle(items)
        # Даты: от свежего к старому с разрывами в несколько дней.
        moment = dt.datetime.combine(self.config.created, dt.time()) - dt.timedelta(days=rng.randint(2, 9))
        for item in items:
            item.moment = moment.replace(hour=rng.randint(8, 20), minute=rng.randint(0, 59),
                                         second=rng.randint(0, 59))
            moment -= dt.timedelta(days=rng.randint(1, 7))
            pool = TAGS[item.kind]
            item.tags = [tag[index] for tag in rng.sample(pool, rng.randint(1, 2))]
            if rng.chance(0.3):
                item.owner = rng.choice(self.people[:5])
        for item in rng.sample(items, rng.randint(3, 4)):
            item.starred = True

        collections: list[Collection] = []
        for key, title_en, title_ru, blurb_en, blurb_ru, wants in rng.sample(COLLECTIONS, 4):
            collections.append(Collection(key=key, title=(title_en, title_ru)[index],
                                          blurb=(blurb_en, blurb_ru)[index], wants=wants))
        for collection in collections:
            photos = 0
            for item in items:
                if item.collection is not None:
                    continue
                fits = item.kind in collection.wants or item.source in collection.wants
                if item.kind == "photo" and fits:
                    if photos >= 3:
                        continue
                    photos += 1
                if fits:
                    item.collection = collection
                    collection.items.append(item)
            collection.owner = "you" if rng.chance(0.6) else rng.choice(self.people[:5])
            collection.members = rng.sample(self.people[:6], rng.randint(2, 3))
        collections = [collection for collection in collections if collection.items]
        for collection in collections:
            collection.moment = max(item.moment for item in collection.items)
        collections.sort(key=lambda collection: collection.moment, reverse=True)
        return items, collections

    def choose_urls(self) -> Urls:
        for name in FIXED_FILES:
            if conflicts(name, self.config.reserved):
                raise SiteError(
                    f"путь XHTTP совпадает с началом обязательного адреса сайта /{name}: "
                    "сайт в корне FRONT с таким путём невозможен"
                )
        for attempt in range(256):
            self.urls = pick_urls(self.config, attempt)
            if not any(conflicts(path, self.config.reserved) for path in self.planned_paths()):
                return self.urls
        raise SiteError("не удалось подобрать адреса сайта, не пересекающиеся с путём XHTTP")

    def planned_paths(self) -> list[str]:
        """Все пути сайта (у CSS и JS - без хеша): для проверки пути XHTTP заранее."""
        urls = self.urls
        pages = [self.app_url(), self.library_url(), self.collections_url(), self.shared_url(),
                 self.simple_url(urls.help), self.simple_url(urls.about), self.simple_url(urls.contact),
                 self.simple_url(urls.signin), self.simple_url(urls.privacy), self.simple_url(urls.terms)]
        pages += [self.library_url(kind) for kind in KINDS]
        pages += [self.collection_url(collection) for collection in self.collections]
        pages += [self.file_url(item) for item in self.items]
        paths = [urls.file(page) for page in pages]
        for item in self.items:
            # Хеш в имени файла станет известен после сборки: проверяется начало.
            paths += [f"{urls.media}/{item.stem}.", f"{urls.media}/{item.stem}-preview."]
        paths += [f"{urls.assets}/{name}." for name in (urls.style, urls.script, urls.social, urls.icons)]
        return paths

    # -- адреса --------------------------------------------------------------

    def app_url(self) -> str:
        return f"/{self.urls.app}/"

    def library_url(self, kind: str = "") -> str:
        if kind:
            return self.urls.page(self.urls.app, self.urls.library, self.urls.kinds[KINDS.index(kind)])
        return self.urls.page(self.urls.app, self.urls.library)

    def collections_url(self) -> str:
        return self.urls.page(self.urls.app, self.urls.collections)

    def collection_url(self, collection: Collection) -> str:
        return self.urls.page(self.urls.app, self.urls.collections, collection.key)

    def shared_url(self) -> str:
        return self.urls.page(self.urls.app, self.urls.shared)

    def file_url(self, item: Item) -> str:
        return self.urls.page(self.urls.app, self.urls.files, item.key)

    def simple_url(self, section: str) -> str:
        return self.urls.page(section)

    def media_path(self, item: Item) -> str:
        """Адрес файла медиатеки. В имени - начало хеша содержимого: файлы долго
        хранятся в кэше браузера и CDN, а после смены языка или обновления
        сборщика тот же адрес не должен отдать прежние байты."""
        return f"{self.urls.media}/{item.stem}.{item.digest}.{item.fmt.lower()}"

    def thumb_path(self, item: Item) -> str:
        if item.kind == "photo":
            return self.media_path(item)
        return f"{self.urls.media}/{item.stem}-preview.{item.thumb_digest}.svg"

    def absolute(self, address: str) -> str:
        return f"https://{self.config.domain}{address}"

    # -- файлы медиатеки -------------------------------------------------------

    def render_media(self) -> None:
        seed = self.config.seed
        values = self.skin.values
        for item in self.items:
            moment = stamp(item.moment)
            if item.kind == "photo":
                hero = Rng(seed, "photo-wide", item.source).chance(0.25)
                width, height = (HERO_WIDTH, HERO_HEIGHT) if hero else (CARD_WIDTH, CARD_HEIGHT)
                mood = Rng(seed, "photo-mood", item.source).choice(MOTIF_MOODS[item.source])
                item.data = self.svg(item.title, scene(Rng(seed, "photo", item.source), item.source, mood, width,
                                                       height, hero), width, height)
                item.width, item.height = width, height
            elif item.kind == "video":
                # Точки ролика идут в файл как есть, и в них изредка
                # складывается слово из списка SUSPICIOUS: тогда сцена
                # рисуется заново с другой попыткой.
                for attempt in range(16):
                    clip = CLIP_BUILDERS[item.source](Rng(seed, "clip", item.source, *(attempt,) * bool(attempt)))
                    data = cached((seed, "video", item.source, moment, attempt), lambda: clip_video(clip, moment))
                    if not SUSPICIOUS.search(data):
                        break
                item.data, item.clip = data, clip
                item.thumb = clip_poster(clip, item.title)
                item.width, item.height, item.fps = clip.width, clip.height, clip.fps
                item.seconds = clip.frames / clip.fps
            elif item.kind == "audio":
                for attempt in range(16):
                    labels = (item.source, *(attempt,) * bool(attempt))
                    samples = cached((seed, "sound", *labels), lambda: sound(item.source, Rng(seed, "sound", *labels),
                                                                              16000))
                    data = cached((seed, "flac", *labels), lambda: flac_file(samples, 16000))
                    if not SUSPICIOUS.search(data):
                        break
                item.data, item.samples = data, samples
                item.rate = 16000
                item.seconds = len(samples) / 16000
                item.thumb = waveform_svg(samples, item.title, values["primary"], values["tint"])
            elif item.fmt == "PDF":
                pages = self.document_pages(item)
                item.data = pdf_file(pages, DOC_TITLES[item.source][0], item.moment)
                item.pages = len(pages)
                item.thumb = page_svg(pages[0], item.title)
            else:
                lines = self.text_document(item)
                item.data = ("\n".join(lines) + "\n").encode("utf-8")
                item.lines = len(lines)
                item.excerpt = "\n".join(lines[:14])
                item.thumb = text_page_svg(lines, item.title)
            item.digest = hashlib.sha256(item.data).hexdigest()[:8]
            if item.thumb:
                item.thumb_digest = hashlib.sha256(item.thumb).hexdigest()[:8]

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

    def document_pages(self, item: Item) -> list[list[tuple]]:
        """Страницы PDF (по-английски: стандартные шрифты PDF не знают кириллицы)."""
        values = self.skin.values
        ink, muted, line = "#1f2933", "#5b6675", "#d9dee5"
        primary, accent = values["primary"], values["accent"]
        brand = self.title if re.fullmatch(r"[\x20-\x7e]*", self.title) else "Studio"
        month = f"{TEXT['en']['months_long'][item.moment.month - 1]} {item.moment.year}"
        rng = Rng(self.config.seed, "document", item.source)
        if item.source == "guidelines":
            cover = [("rect", 0, 0, 595, 842, primary)]
            cover += emblem_items(self.skin.emblem, 56, 120, 150, "#ffffff", accent)
            cover += [("text", 56, 560, 40, True, "#ffffff", "Brand guidelines"),
                      ("text", 56, 600, 18, False, "#ffffff", brand),
                      ("text", 56, 780, 12, False, "#ffffff", f"Version 2.{rng.randint(0, 4)}  |  {month}")]
            swatches = [("Primary", primary), ("Accent", accent), ("Ink", values["ink"]), ("Surface", values["tint"])]
            colour = [("text", 56, 90, 28, True, ink, "Colour"),
                      ("text", 56, 120, 12, False, muted, "Use the primary colour for actions and the accent sparingly.")]
            for row, (label, color) in enumerate(swatches):
                top = 160 + row * 150
                red, green, blue = rgb(color)
                colour += [("rect", 56, top, 200, 120, color), ("line", 56, top + 120, 256, top + 120, 0.5, line),
                           ("text", 280, top + 34, 16, True, ink, label),
                           ("text", 280, top + 60, 12, False, muted, f"HEX {color.upper()}"),
                           ("text", 280, top + 80, 12, False, muted, f"RGB {red} {green} {blue}")]
            type_page = [("text", 56, 90, 28, True, ink, "Typography and logo"),
                         ("text", 56, 220, 120, True, ink, "Aa"),
                         ("text", 260, 160, 14, True, ink, "Headings: bold, tight tracking"),
                         ("text", 260, 184, 12, False, muted, "Body text: regular, 1.6 line height"),
                         ("text", 260, 208, 12, False, muted, "Never set text in all capitals"),
                         ("text", 56, 330, 16, True, ink, "Clear space")]
            type_page += [("rect", 56, 350, 220, 220, values["tint"])]
            type_page += emblem_items(self.skin.emblem, 96, 390, 140, primary, accent)
            for x0, y0, x1, y1 in ((76, 370, 256, 370), (76, 550, 256, 550), (76, 370, 76, 550), (256, 370, 256, 550)):
                type_page.append(("line", x0, y0, x1, y1, 0.6, muted))
            type_page += [("text", 310, 380, 16, True, ink, "Do"),
                          ("text", 310, 404, 12, False, muted, "Keep the mark on plain backgrounds"),
                          ("text", 310, 424, 12, False, muted, "Use the supplied colour versions"),
                          ("text", 310, 470, 16, True, ink, "Don't"),
                          ("text", 310, 494, 12, False, muted, "Stretch, rotate or outline the mark"),
                          ("text", 310, 514, 12, False, muted, "Place it on busy photographs")]
            return [cover, colour, type_page]
        if item.source == "schedule":
            start = item.moment + dt.timedelta(days=rng.randint(10, 20))
            page = [("rect", 0, 0, 595, 110, primary),
                    ("text", 56, 64, 26, True, "#ffffff", "Shoot schedule"),
                    ("text", 56, 90, 12, False, "#ffffff", f"{brand}  |  prepared {item.moment.day} {month}"),
                    ("text", 56, 160, 11, True, muted, "DAY"), ("text", 110, 160, 11, True, muted, "DATE"),
                    ("text", 200, 160, 11, True, muted, "LOCATION"), ("text", 360, 160, 11, True, muted, "CALL"),
                    ("text", 420, 160, 11, True, muted, "FOCUS"),
                    ("line", 56, 172, 539, 172, 0.8, line)]
            places = ("Studio A", "Harbour front", "Old town", "Rooftop terrace", "Botanical garden", "Studio B")
            focus = ("Product stills", "Wide landscapes", "Street details", "Golden hour", "Close-ups", "Pick-ups")
            for row in range(6):
                day = start + dt.timedelta(days=row + row // 3)
                y = 200 + row * 44
                page += [("text", 56, y, 12, True, ink, f"{row + 1:02d}"),
                         ("text", 110, y, 12, False, ink, f"{day.day} {TEXT['en']['months'][day.month - 1]}"),
                         ("text", 200, y, 12, False, ink, places[(row + rng.below(6)) % 6]),
                         ("text", 360, y, 12, False, ink, f"{rng.randint(6, 9):02d}:{rng.choice((0, 15, 30, 45)):02d}"),
                         ("text", 420, y, 12, False, ink, focus[row]),
                         ("line", 56, y + 16, 539, y + 16, 0.5, line)]
            page += [("text", 56, 520, 14, True, ink, "Notes"),
                     ("text", 56, 544, 12, False, muted, "Weather backup: move outdoor days by 24 hours."),
                     ("text", 56, 564, 12, False, muted, "Deliver selects to the shared collection by the next morning.")]
            return [page]
        frames = ("Wide shot of the harbour at dawn", "Boat crosses the frame", "Close-up: hands on the rope",
                  "Clouds drift over the town", "Title card with the logo", "Night skyline, slow push in")
        pages = []
        for page_index in range(2):
            page = [("text", 56, 70, 24, True, ink, "Storyboard"),
                    ("text", 56, 94, 12, False, muted, f"{brand}  |  page {page_index + 1} of 2")]
            for slot in range(3):
                number = page_index * 3 + slot
                top = 130 + slot * 230
                sky = mix(primary, "#ffffff", 0.55 + 0.1 * slot)
                page += [("rect", 56, top, 300, 168, sky),
                         ("rect", 56, top + 110, 300, 58, mix(primary, "#000000", 0.2)),
                         ("poly", ellipse_points(110 + slot * 80, top + 70, 20, 20, 24), accent),
                         ("text", 380, top + 30, 14, True, ink, f"Frame {number + 1:02d}"),
                         ("text", 380, top + 54, 12, False, muted, frames[number]),
                         ("text", 380, top + 74, 12, False, muted, f"{rng.randint(2, 6)} seconds")]
            pages.append(page)
        return pages

    def text_document(self, item: Item) -> list[str]:
        rng = Rng(self.config.seed, "document", item.source)
        date = self.long_date(item.moment)
        if item.source == "notes":
            number = rng.randint(8, 24)
            if self.en:
                lines = [f"Episode {number}: Working with natural light", f"Recorded {date}", "",
                         "00:00  Intro music (podcast-intro.flac)", "00:42  Welcome and what's new",
                         "03:15  Planning a shoot around the weather", "11:40  Golden hour versus blue hour",
                         "19:05  Listener questions", "27:30  Wrap-up and next episode", "",
                         "Links mentioned", "- Shoot schedule (in the Spring campaign collection)",
                         "- Brand guidelines, colour section", "", "Credits",
                         f"Host: {self.people[0]}  Producer: {self.people[1]}"]
            else:
                lines = [f"Выпуск {number}: работа с естественным светом", f"Записан {date}", "",
                         "00:00  Музыка заставки (podcast-intro.flac)", "00:42  Приветствие и новости",
                         "03:15  Как планировать съёмку с учётом погоды", "11:40  Золотой час и синий час",
                         "19:05  Вопросы слушателей", "27:30  Итоги и следующий выпуск", "",
                         "Упомянутые материалы", "- План съёмок (в коллекции «Весенняя кампания»)",
                         "- Брендбук, раздел о цвете", "", "Над выпуском работали",
                         f"Ведущий: {self.people[0]}  Продюсер: {self.people[1]}"]
            return lines
        if self.en:
            items = ["Hero images exported at 2x and 1x", "Alt text written for every image",
                     "Night loop trimmed to 6 seconds", "Sound logo approved by the brand team",
                     "Colours checked against the guidelines", "Files named and added to the collection",
                     "Share link sent to the client", "Final sign-off recorded"]
            head = [f"Delivery checklist: website refresh", f"Updated {date}", ""]
        else:
            items = ["Главные изображения выгружены в 2x и 1x", "У каждого изображения есть подпись",
                     "Ночной ролик обрезан до 6 секунд", "Звуковой логотип утверждён",
                     "Цвета сверены с брендбуком", "Файлы названы и добавлены в коллекцию",
                     "Ссылка отправлена клиенту", "Финальное согласование получено"]
            head = ["Чек-лист сдачи: обновление сайта", f"Обновлён {date}", ""]
        # Порядок пунктов и то, что уже сделано, у каждой установки свои.
        rng.shuffle(items)
        done = set(rng.sample(range(len(items)), rng.randint(3, 6)))
        return head + [f"[{'x' if index in done else ' '}] {entry}" for index, entry in enumerate(items)]

    def og_image(self, attempt: int = 0) -> bytes:
        """Картинка для соцсетей 1200x630: эмблема и шесть плиток медиатеки.

        Настроения, рельеф, солнце и плитка с роликом выбираются по зерну: у
        каждой установки своя картинка, а не одна из шестидесяти общих.
        """
        values = self.skin.values
        rng = Rng(self.config.seed, "social", *(attempt,) * bool(attempt))
        canvas = Canvas(1200, 630, "rgb")
        canvas.gradient(0, 630, [(0, values["deep"]), (630, mix(values["deep"], values["primary"], 0.55))])
        canvas.polygon(rounded_rect(96, 195, 240, 240, 56), values["primary"])
        raster_items(canvas, emblem_items(self.skin.emblem, 96, 195, 240, "#ffffff", values["accent"]))
        moods = rng.sample(list(MOODS), 6)
        player = rng.below(6)
        for index in range(6):
            column, row = index % 3, index // 3
            x, y = 430 + column * 236, 110 + row * 220
            mood = MOODS[moods[index]]
            canvas.polygon(rounded_rect(x, y, 212, 190, 18), "#ffffff")
            canvas.polygon(rounded_rect(x + 10, y + 10, 192, 124, 12), mood["sky"][1])
            heights = [rng.randint(62, 104) for _ in range(5)]
            ridge = [(x + 10 + step * 48, y + height) for step, height in enumerate(heights)]
            canvas.polygon([*ridge, (x + 202, y + 122), (x + 190, y + 134), (x + 22, y + 134), (x + 10, y + 122)],
                           mood["near"])
            canvas.disc(x + rng.randint(40, 170), y + rng.randint(34, 56), rng.randint(11, 18), mood["sun"])
            if index == player:
                canvas.disc(x + 106, y + 72, 26, "#ffffff", 0.92)
                canvas.polygon([(x + 98, y + 58), (x + 98, y + 86), (x + 120, y + 72)], values["primary"])
            canvas.polygon(rounded_rect(x + 14, y + 148, rng.randint(90, 150), 10, 5), values["line"])
            canvas.polygon(rounded_rect(x + 14, y + 166, rng.randint(50, 90), 8, 4), mix(values["line"], "#ffffff", 0.4))
        return canvas_png(canvas)

    # -- кирпичики вёрстки ---------------------------------------------------

    def add(self, path: str, content: bytes | str, moment: dt.datetime) -> None:
        data = content.encode("utf-8") if isinstance(content, str) else content
        self.files[path] = (data, stamp(moment))

    def add_page(self, address: str, html_text: str, moment: dt.datetime) -> None:
        self.add(self.urls.file(address), html_text, moment)

    def icon(self, name: str) -> str:
        """Значок из общего спрайта: на странице - одна короткая ссылка вместо фигур."""
        if name not in ICONS:
            raise KeyError(name)
        return f'<svg class="icon" aria-hidden="true" focusable="false"><use href="{self.sprite_url}#{name}"/></svg>'

    def sprite(self) -> bytes:
        """Спрайт значков. Порядок символов свой у каждой установки: одинаковый
        файл с одинаковым хешем в имени на всех FRONT был бы общей приметой."""
        names = list(ICONS)
        Rng(self.config.seed, "sprite").shuffle(names)
        symbols = "".join(f'<symbol id="{name}" viewBox="0 0 24 24">{ICONS[name]}</symbol>' for name in names)
        return f'<svg xmlns="http://www.w3.org/2000/svg">{symbols}</svg>\n'.encode("utf-8")

    def emblem(self, light: bool = False) -> str:
        values = self.skin.values
        ground, mark = ("#ffffff", values["primary"]) if light else (values["primary"], "#ffffff")
        return (
            '<svg class="emblem" viewBox="0 0 48 48" aria-hidden="true" focusable="false">'
            f'<rect width="48" height="48" rx="11" fill="{ground}"/>'
            f'{emblem_shapes(self.skin.emblem, mark, values["accent"])}</svg>'
        )

    def brand(self, light: bool = False, href: str = "/") -> str:
        first, second = self.wordmark
        extra = f'<span class="wm-b">{esc(second)}</span>' if second else ""
        tone = " light" if light else ""
        return (
            f'<a class="{self.skin.names["brand"]}{tone}" href="{href}" aria-label="{esc(self.title)}">'
            f'{self.emblem(light)}<span class="wm"><span class="wm-a">{esc(first)}</span>{extra}</span></a>'
        )

    def button(self, label: str, href: str, style: str = "primary", icon: str = "", extra: str = "") -> str:
        mark = self.icon(icon) if icon else ""
        return f'<a class="{self.skin.names["button"]} {style}" href="{href}"{extra}>{mark}<span>{esc(label)}</span></a>'

    def action(self, label: str, icon: str, style: str, extra: str) -> str:
        return (f'<button class="{self.skin.names["button"]} {style}" type="button"{extra}>'
                f'{self.icon(icon)}<span>{esc(label)}</span></button>')

    def initials(self, name: str) -> str:
        if name == "you":
            return self.text["you"][:1]
        return "".join(part[0] for part in name.split()[:2])

    def avatar(self, name: str) -> str:
        tone = sum(ord(char) for char in name) % 5
        label = esc(self.owner_name(name))
        return f'<span class="avatar t{tone}" title="{label}" aria-label="{label}">{esc(self.initials(name))}</span>'

    def head(self, address: str, title: str, description: str) -> list[str]:
        full_title = f"{title} | {self.title}" if title else f"{self.title}: {self.eyebrow}"
        share = self.absolute(self.social_url)
        alt = self.text["og_alt"].format(brand=self.title)
        return [
            "<!doctype html>",
            f'<html lang="{self.lang}">',
            "<head>",
            '<meta charset="utf-8">',
            '<meta name="viewport" content="width=device-width, initial-scale=1">',
            f"<title>{esc(full_title)}</title>",
            f'<meta name="description" content="{esc(description)}">',
            '<meta name="robots" content="noindex, nofollow">',
            f'<meta name="theme-color" content="{self.skin.values["primary"]}">',
            '<link rel="icon" href="/favicon.ico" sizes="32x32">',
            '<link rel="icon" href="/favicon.svg" type="image/svg+xml">',
            '<link rel="apple-touch-icon" href="/apple-touch-icon.png">',
            f'<meta property="og:site_name" content="{esc(self.title)}">',
            f'<meta property="og:title" content="{esc(title or self.title)}">',
            f'<meta property="og:description" content="{esc(description)}">',
            '<meta property="og:type" content="website">',
            f'<meta property="og:url" content="{esc(self.absolute(address))}">',
            f'<meta property="og:image" content="{esc(share)}">',
            '<meta property="og:image:width" content="1200">',
            '<meta property="og:image:height" content="630">',
            f'<meta property="og:image:alt" content="{esc(alt)}">',
            f'<meta property="og:locale" content="{"en_GB" if self.en else "ru_RU"}">',
            '<meta name="twitter:card" content="summary_large_image">',
            f'<meta name="twitter:title" content="{esc(title or self.title)}">',
            f'<meta name="twitter:description" content="{esc(description)}">',
            f'<meta name="twitter:image" content="{esc(share)}">',
            f'<meta name="twitter:image:alt" content="{esc(alt)}">',
            f'<link rel="stylesheet" href="{self.style_url}">',
            f'<script src="{self.script_url}" defer></script>',
        ]

    # -- сайт: шапка и подвал --------------------------------------------------

    def nav_items(self, section: str) -> str:
        text = self.text
        links = (
            ("product", "/#features", text["nav_product"]),
            ("workspace", self.app_url(), text["nav_workspace"]),
            ("help", self.simple_url(self.urls.help), text["nav_help"]),
            ("about", self.simple_url(self.urls.about), text["nav_about"]),
            ("contact", self.simple_url(self.urls.contact), text["nav_contact"]),
        )
        current = ' aria-current="page"'
        return "".join(
            f'<a href="{link}"{current if key == section else ""}>{esc(label)}</a>' for key, link, label in links
        )

    def header(self, section: str) -> list[str]:
        names, text = self.skin.names, self.text
        items = self.nav_items(section)
        signin = self.simple_url(self.urls.signin)
        current = ' aria-current="page"' if section == "signin" else ""
        return [
            f'<a class="skip" href="#main">{esc(text["skip"])}</a>',
            f'<header class="{names["header"]}">',
            f'<div class="{names["wrap"]} bar">',
            self.brand(),
            f'<nav class="{names["nav"]}" aria-label="{esc(text["nav_main"])}">{items}</nav>',
            '<div class="bar-end">',
            f'<a class="signin" href="{signin}"{current}>{esc(text["nav_signin"])}</a>',
            self.button(text["cta_open_short"], self.app_url(), "primary bar-cta"),
            f'<details class="{names["menu"]}" data-menu>',
            f'<summary aria-label="{esc(text["menu"])}">{self.icon("menu")}</summary>',
            f'<nav class="menu-panel" aria-label="{esc(text["nav_mobile"])}">{items}'
            f'<a href="{signin}"{current}>{esc(text["nav_signin"])}</a></nav>',
            "</details>",
            "</div>",
            "</div>",
            "</header>",
        ]

    def footer(self) -> list[str]:
        names, text, contacts = self.skin.names, self.text, self.contacts
        product = [
            (text["app_overview"], self.app_url()),
            (text["app_library"], self.library_url()),
            (text["app_collections"], self.collections_url()),
            (text["app_shared"], self.shared_url()),
        ]
        company = [
            (text["nav_about"], self.simple_url(self.urls.about)),
            (text["nav_help"], self.simple_url(self.urls.help)),
            (text["nav_contact"], self.simple_url(self.urls.contact)),
            (text["nav_signin"], self.simple_url(self.urls.signin)),
        ]

        def column(title: str, links: list[tuple[str, str]]) -> str:
            rows = "".join(f'<li><a href="{href}">{esc(label)}</a></li>' for label, href in links)
            return f"<div><h2>{esc(title)}</h2><ul>{rows}</ul></div>"

        phone = ""
        if contacts["phone"]:
            phone_link = "tel:" + re.sub(r"[^0-9+]", "", contacts["phone"])
            phone = f'<li>{self.icon("phone")}<a href="{phone_link}">{esc(contacts["phone"])}</a></li>'
        return [
            f'<footer class="{names["footer"]}">',
            f'<div class="{names["wrap"]}">',
            '<div class="foot-grid">',
            f'<div class="foot-brand">{self.brand(light=True)}<p>{esc(text["footer_blurb"])}</p></div>',
            column(text["footer_product"], product),
            column(text["footer_company"], company),
            f'<div><h2>{esc(text["footer_contact"])}</h2><ul class="foot-contact">'
            f'<li>{self.icon("pin")}<span>{esc(contacts["address"])}</span></li>'
            f'{phone}'
            f'<li>{self.icon("mail")}<a href="mailto:{esc(contacts["email"])}">{esc(contacts["email"])}</a></li>'
            "</ul></div>",
            "</div>",
            '<div class="foot-bottom">',
            f"<span>&copy; {self.newest.year} {esc(self.title)}. {esc(text['footer_rights'])}</span>",
            '<span class="foot-links">'
            f'<a href="{self.simple_url(self.urls.privacy)}">{esc(text["privacy_page"])}</a>'
            f'<a href="{self.simple_url(self.urls.terms)}">{esc(text["terms_page"])}</a></span>',
            "</div>",
            f'<p class="foot-note">{esc(text["footer_note"])}</p>',
            "</div>",
            "</footer>",
        ]

    def document(self, address: str, title: str, description: str, body: list[str], section: str = "",
                 jsonld: str = "") -> str:
        head = self.head(address, title, description)
        if jsonld:
            head.append('<script type="application/ld+json">' + jsonld.replace("<", "\\u003c") + "</script>")
        head += ["</head>", '<body class="site">']
        return "\n".join([
            *head, *self.header(section), '<main id="main">', *body, "</main>", *self.footer(),
            '<div class="toasts" data-toasts aria-live="polite"></div>', "</body>", "</html>",
        ]) + "\n"

    def section(self, body: list[str], style: str = "", ident: str = "", label: str = "") -> list[str]:
        names = self.skin.names
        tone = f" {style}" if style else ""
        anchor = f' id="{ident}"' if ident else ""
        aria = f' aria-labelledby="{label}"' if label else ""
        return [f'<section class="{names["section"]}{tone}"{anchor}{aria}>', f'<div class="{names["wrap"]}">', *body,
                "</div>", "</section>"]

    def section_head(self, eyebrow: str, title: str, lead: str = "", ident: str = "", center: bool = False) -> str:
        names = self.skin.names
        note = f'<p class="{names["note"]}">{esc(lead)}</p>' if lead else ""
        tone = " center" if center else ""
        anchor = f' id="{ident}"' if ident else ""
        return (f'<div class="section-head{tone}"><p class="eyebrow">{esc(eyebrow)}</p>'
                f"<h2{anchor}>{esc(title)}</h2>{note}</div>")

    def crumbs(self, trail: list[tuple[str, str]]) -> str:
        parts = []
        for label, href in trail:
            parts.append(f'<a href="{href}">{esc(label)}</a>' if href else f'<span aria-current="page">{esc(label)}</span>')
        joined = '<span class="sep" aria-hidden="true">/</span>'.join(parts)
        label = "Breadcrumb" if self.en else "Навигационная цепочка"
        return f'<nav class="{self.skin.names["crumbs"]}" aria-label="{label}">{joined}</nav>'

    def page_head(self, title: str, lead: str, trail: list[tuple[str, str]]) -> list[str]:
        names = self.skin.names
        note = f'<p class="lead">{esc(lead)}</p>' if lead else ""
        return [
            '<section class="page-head">',
            f'<div class="{names["wrap"]}">',
            self.crumbs([(self.text["home"], "/"), *trail]),
            f"<h1>{esc(title)}</h1>",
            note,
            "</div>",
            "</section>",
        ]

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
            '<div class="form-msg" data-msg hidden role="status"></div>'
            f"{footer}</form>"
        )

    def org_jsonld(self) -> str:
        document = {
            "@context": "https://schema.org",
            "@type": "Organization",
            "name": self.title,
            "url": self.absolute("/"),
            "logo": self.absolute("/apple-touch-icon.png"),
            "email": self.contacts["email"],
        }
        if self.contacts["phone"]:
            document["telephone"] = self.contacts["phone"]
            document["address"] = {"@type": "PostalAddress", "streetAddress": self.contacts["address"]}
        else:
            document["address"] = {"@type": "PostalAddress", "addressLocality": self.contacts["address"]}
        return json.dumps(document, ensure_ascii=False)

    # -- рабочая панель: оболочка ----------------------------------------------

    def sidebar(self, section: str) -> list[str]:
        names, text = self.skin.names, self.text
        counts = {kind: sum(1 for item in self.items if item.kind == kind) for kind in KINDS}

        def link(key: str, href: str, icon: str, label: str, count: int | None = None, sub: bool = False) -> str:
            current = ' aria-current="page"' if key == section else ""
            badge = f'<span class="side-count">{count}</span>' if count is not None else ""
            tone = " sub" if sub else ""
            return (f'<li><a class="side-link{tone}" href="{href}"{current}>{self.icon(icon)}'
                    f"<span>{esc(label)}</span>{badge}</a></li>")

        rows = [
            link("overview", self.app_url(), "home", text["app_overview"]),
            link("library", self.library_url(), "layers", text["app_all"], len(self.items)),
            *(link(kind, self.library_url(kind), kind, self.kind_name(kind), counts[kind], True) for kind in KINDS),
            link("collections", self.collections_url(), "folder", text["app_collections"], len(self.collections)),
            link("shared", self.shared_url(), "users", text["app_shared"]),
            link("starred", self.library_url() + "#starred", "star", text["app_starred"]),
        ]
        sizes = {kind: sum(len(item.data) for item in self.items if item.kind == kind) for kind in KINDS}
        total = sum(sizes.values()) or 1
        bar, start = [], 0.0
        for index, kind in enumerate(KINDS):
            share = sizes[kind] / total * 100
            bar.append(f'<rect class="u{index}" x="{num(start)}" y="0" width="{num(share)}" height="8"/>')
            start += share
        legend = "".join(
            f'<li><span class="dot u{index}" aria-hidden="true"></span>{esc(self.kind_name(kind))}'
            f"<b>{esc(self.size_text(sizes[kind]))}</b></li>" for index, kind in enumerate(KINDS)
        )
        summary = text["storage_total"].format(
            n=self.count_text(len(self.items), text["items_forms"]), size=self.size_text(total))
        return [
            f'<aside class="{names["sidebar"]}" id="sidebar" data-sidebar aria-label="{esc(text["app_nav"])}">',
            f'<div class="side-top">{self.brand(href=self.app_url())}'
            f'<button class="icon-btn side-close" type="button" data-sidebar-close '
            f'aria-label="{esc(text["app_close_menu"])}">{self.icon("close")}</button></div>',
            self.action(text["upload"], "upload", "primary full side-upload", " data-upload-open"),
            f'<nav aria-label="{esc(text["app_nav"])}"><ul class="side-list">{"".join(rows)}</ul></nav>',
            f'<div class="usage"><p class="usage-title">{esc(text["storage_title"])}</p>'
            f'<svg class="usage-bar" viewBox="0 0 100 8" preserveAspectRatio="none" aria-hidden="true" '
            f'focusable="false">{"".join(bar)}</svg>'
            f'<ul class="usage-legend">{legend}</ul><p>{esc(summary)}</p></div>',
            '<div class="side-foot">'
            f'<a href="{self.simple_url(self.urls.help)}">{self.icon("help")}<span>{esc(text["nav_help"])}</span></a>'
            f'<a href="/">{self.icon("back")}<span>{esc(text["app_back"])}</span></a></div>',
            "</aside>",
        ]

    def topbar(self) -> list[str]:
        text = self.text
        return [
            '<header class="app-top">',
            f'<button class="icon-btn menu-btn" type="button" data-sidebar-open aria-controls="sidebar" '
            f'aria-expanded="false" aria-label="{esc(text["app_open_menu"])}">{self.icon("menu")}</button>',
            f'<div class="find" role="search"><label class="visually-hidden" for="q">{esc(text["search_label"])}</label>'
            f'{self.icon("search")}<input id="q" type="search" placeholder="{esc(text["search_placeholder"])}" '
            f'autocomplete="off" spellcheck="false" data-search data-target="{self.library_url()}">'
            '<kbd aria-hidden="true">/</kbd></div>',
            self.action(text["upload"], "upload", "outline top-upload", " data-upload-open"),
            '<details class="account" data-menu>'
            f'<summary aria-label="{esc(text["account_menu"])}"><span class="avatar me">D</span></summary>'
            f'<div class="account-panel"><strong>{esc(text["account"])}</strong><p>{esc(text["account_note"])}</p>'
            f'<a href="{self.simple_url(self.urls.signin)}">{esc(text["account_signin"])}</a></div></details>',
            "</header>",
            f'<p class="demo-strip">{self.icon("info")}<span>{esc(text["demo_note"])}</span></p>',
        ]

    FACT_KEYS = ("meta_type", "meta_format", "meta_size", "meta_dimensions", "meta_duration", "meta_frames",
                 "meta_rate", "meta_pages", "meta_lines", "meta_modified", "meta_owner", "meta_collection",
                 "meta_tags")

    def ui_text(self) -> str:
        """Строки интерфейса для сценария (данные, не код: CSP их не касается).

        Панель сведений и окна (просмотр, «поделиться», «загрузка») сценарий
        строит сам из этих строк: так их разметка не повторяется на каждой
        странице.
        """
        text = self.text
        keys = ("star", "unstar", "download", "share", "preview_open", "preview_error", "preview_none",
                "share_copied", "share_copy_failed", "upload_waiting", "upload_reading", "upload_preparing",
                "upload_ready", "upload_unsupported", "upload_too_big", "upload_broken", "upload_too_many",
                "upload_toast", "local_badge", "local_remove", "toast_starred", "toast_unstarred", "toast_close",
                "meta_type", "meta_format", "meta_size", "meta_dimensions", "meta_duration", "meta_modified",
                "type_photo_one", "type_video_one", "type_audio_one", "type_doc_one", "duration_seconds",
                "details", "details_close", "file_page", "preview_close", "preview_prev", "preview_next",
                "share_title", "share_done", "share_link", "share_copy", "share_access", "share_anyone",
                "share_invited", "share_download", "share_expiry", "share_password", "share_note", "upload_title",
                "upload_done", "upload_demo", "upload_drop", "upload_or", "upload_choose", "upload_limits",
                "share_title_collection", "share_link_collection", "share_note_collection", "upload_no_preview",
                "upload_toast_here", "local_gone")
        data = {key: text[key] for key in keys}
        data["count_forms"] = list(text["count_forms"])
        data["units"] = list(text["size_units"])
        data["months"] = list(text["months"])
        data["labels"] = [text[key] for key in self.FACT_KEYS]
        data["sprite"] = self.sprite_url
        data["classes"] = {"button": self.skin.names["button"], "panel": self.skin.names["panel"]}
        return json.dumps(data, ensure_ascii=False).replace("<", "\\u003c")

    def dialogs(self) -> list[str]:
        return [
            '<div class="scrim" data-scrim hidden></div>',
            '<div class="toasts" data-toasts aria-live="polite"></div>',
            f'<script type="application/json" id="ui-text">{self.ui_text()}</script>',
        ]

    def app_document(self, address: str, title: str, description: str, section: str, body: list[str]) -> str:
        head = self.head(address, title, description) + ["</head>", '<body class="in-app">']
        return "\n".join([
            *head,
            f'<a class="skip" href="#main">{esc(self.text["skip"])}</a>',
            '<div class="app-shell">',
            *self.sidebar(section),
            '<div class="app-main">',
            *self.topbar(),
            '<main id="main" class="app-content">',
            *body,
            "</main>",
            "</div>",
            "</div>",
            *self.dialogs(),
            "</body>",
            "</html>",
        ]) + "\n"

    # -- рабочая панель: файлы -------------------------------------------------

    def facts(self, item: Item) -> list[tuple[str, str]]:
        text = self.text
        rows = [(text["meta_type"], self.kind_name(item.kind, True)), (text["meta_format"], item.fmt),
                (text["meta_size"], f"{self.size_text(len(item.data))} ({self.bytes_text(len(item.data))})")]
        if item.width:
            rows.append((text["meta_dimensions"], f"{item.width} × {item.height}"))
        if item.seconds:
            rows.append((text["meta_duration"], self.seconds_text(item.seconds)))
        if item.fps:
            rows.append((text["meta_frames"], str(item.fps)))
        if item.rate:
            rows.append((text["meta_rate"], f"{item.rate // 1000} kHz" if self.en else f"{item.rate // 1000} кГц"))
        if item.pages:
            rows.append((text["meta_pages"], str(item.pages)))
        if item.lines:
            rows.append((text["meta_lines"], str(item.lines)))
        rows.append((text["meta_modified"], self.long_date(item.moment)))
        rows.append((text["meta_owner"], self.owner_name(item.owner)))
        if item.collection:
            rows.append((text["meta_collection"], item.collection.title))
        rows.append((text["meta_tags"], ", ".join(item.tags)))
        return rows

    def info(self, item: Item) -> str:
        """Сведения о файле для панели и просмотра: короткий JSON для атрибута data-info.

        Подписи сведений не повторяются в каждой карточке: вместо них номер
        подписи из строк интерфейса. Атрибут пишется в одинарных кавычках.
        """
        labels = {self.text[key]: index for index, key in enumerate(self.FACT_KEYS)}
        document = {
            "k": item.kind, "t": item.title, "n": item.name, "f": item.fmt,
            "s": "/" + self.media_path(item), "h": "/" + self.thumb_path(item), "p": self.file_url(item),
            "m": f"{item.fmt} · {self.size_text(len(item.data))} · {self.short_date(item.moment)}",
            "x": [[labels[label], value] for label, value in self.facts(item)],
        }
        if item.excerpt:
            document["e"] = item.excerpt
        raw = json.dumps(document, ensure_ascii=False, separators=(",", ":"))
        return raw.replace("&", "&amp;").replace("'", "&#39;").replace("<", "&lt;").replace(">", "&gt;")

    def badge(self, item: Item) -> str:
        if item.seconds:
            return f'<span class="len-badge">{self.clock(item.seconds)}</span>'
        if item.pages:
            return f'<span class="len-badge">{esc(self.count_text(item.pages, self.text["pages_forms"]))}</span>'
        return ""

    def thumb_img(self, item: Item, lazy: bool = True) -> str:
        if item.kind == "photo":
            width, height = item.width, item.height
        elif item.kind == "video":
            width, height = item.width, item.height
        elif item.kind == "audio":
            width, height = 800, 600
        else:
            width, height = 595, 842
        loading = ' loading="lazy"' if lazy else ""
        return (f'<img src="/{self.thumb_path(item)}" width="{width}" height="{height}" alt="{esc(item.title)}"'
                f"{loading}>")

    def card(self, item: Item) -> str:
        names, text = self.skin.names, self.text
        search = " ".join([item.title, item.name, item.fmt, self.kind_name(item.kind, True), *item.tags,
                           item.collection.title if item.collection else "", self.owner_name(item.owner)]).lower()
        star = text["unstar"] if item.starred else text["star"]
        size = self.size_text(len(item.data))
        date = self.short_date(item.moment)
        return (
            f'<li class="{names["file"]} k-{item.kind}" data-file data-key="{item.key}" data-kind="{item.kind}" '
            f'data-title="{esc(item.title.lower())}" data-search="{esc(search)}" data-size="{len(item.data)}" '
            f'data-date="{stamp(item.moment)}" data-starred="{1 if item.starred else 0}" data-info=\'{self.info(item)}\'>'
            f'<a class="thumb" href="{self.file_url(item)}" tabindex="-1" aria-hidden="true" data-open>'
            f"{self.thumb_img(item)}"
            f'<span class="kind-badge">{self.icon(item.kind)}{item.fmt}</span>{self.badge(item)}</a>'
            '<div class="file-body">'
            f'<a class="file-name" href="{self.file_url(item)}" data-open>{esc(item.title)}</a>'
            f'<span class="file-meta">{item.fmt} · {esc(size)} · {esc(date)}</span>'
            f'<span class="col c-type">{esc(self.kind_name(item.kind, True))}</span>'
            f'<span class="col c-size">{esc(size)}</span>'
            f'<span class="col c-date">{esc(date)}</span>'
            f'<span class="col c-owner">{self.avatar(item.owner)}{esc(self.owner_name(item.owner))}</span>'
            "</div>"
            f'<button class="star-btn" type="button" data-star aria-pressed="{"true" if item.starred else "false"}" '
            f'aria-label="{esc(star)}: {esc(item.title)}">{self.icon("star")}</button>'
            "</li>"
        )

    def file_list(self, items: list[Item]) -> list[str]:
        names, text = self.skin.names, self.text
        heads = (text["col_name"], text["col_type"], text["col_size"], text["col_modified"], text["col_owner"])
        return [
            '<div class="list-head" aria-hidden="true">' + "".join(f"<span>{esc(head)}</span>" for head in heads)
            + "</div>",
            f'<ul class="{names["files"]}" data-files>',
            *(self.card(item) for item in items),
            "</ul>",
        ]

    def toolbar(self, kind: str) -> list[str]:
        text = self.text
        chips = []
        if not kind:
            chips.append(f'<button class="chip" type="button" data-filter="" aria-pressed="true">'
                         f'{esc(text["filter_all"])}<span>{len(self.items)}</span></button>')
            for each in KINDS:
                count = sum(1 for item in self.items if item.kind == each)
                chips.append(f'<button class="chip" type="button" data-filter="{each}" aria-pressed="false">'
                             f'{self.icon(each)}{esc(self.kind_name(each))}<span>{count}</span></button>')
        chips.append(f'<button class="chip" type="button" data-star-filter aria-pressed="false">'
                     f'{self.icon("star")}{esc(text["filter_starred"])}</button>')
        options = "".join(f'<option value="{value}">{esc(label)}</option>' for value, label in text["sorts"])
        return [
            '<div class="toolbar">',
            f'<div class="chips" role="group" aria-label="{esc(text["filter_label"])}">{"".join(chips)}</div>',
            '<div class="tools">',
            f'<label class="tool-label" for="sort">{esc(text["sort_label"])}</label>',
            f'<select id="sort" data-sort autocomplete="off">{options}</select>',
            f'<div class="seg" role="group" aria-label="{esc(text["view_label"])}">'
            f'<button type="button" data-view="grid" aria-pressed="true" aria-label="{esc(text["view_grid"])}">'
            f'{self.icon("grid")}</button>'
            f'<button type="button" data-view="list" aria-pressed="false" aria-label="{esc(text["view_list"])}">'
            f'{self.icon("list")}</button></div>',
            "</div>",
            "</div>",
        ]

    def empty_state(self) -> str:
        text = self.text
        return (f'<div class="empty" data-empty hidden>{self.icon("search")}<h2>{esc(text["empty_title"])}</h2>'
                f'<p>{esc(text["empty_text"])}</p>'
                f'<button class="{self.skin.names["button"]} outline" type="button" data-clear>'
                f'<span>{esc(text["empty_clear"])}</span></button></div>')

    def local_section(self) -> str:
        text = self.text
        return (f'<section class="local" data-local hidden aria-labelledby="local-title">'
                f'<div class="local-head"><h2 id="local-title">{esc(text["local_title"])}</h2>'
                f'<p>{esc(text["local_note"])}</p></div>'
                f'<ul class="{self.skin.names["files"]}" data-local-list data-class="{self.skin.names["file"]}">'
                "</ul></section>")

    def app_head(self, title: str, lead: str, trail: list[tuple[str, str]] | None = None, extra: str = "") -> str:
        crumbs = self.crumbs(trail) if trail else ""
        note = f'<p class="lead">{esc(lead)}</p>' if lead else ""
        return f'<div class="page-top"><div>{crumbs}<h1>{esc(title)}</h1>{note}</div>{extra}</div>'

    # -- страницы сайта --------------------------------------------------------

    def sample(self, kind: str) -> Item:
        """Образец типа для витрины: для документов - брендбук с цветной обложкой."""
        chosen = [item for item in self.items if item.kind == kind]
        return next((item for item in chosen if item.source == "guidelines"), chosen[0])

    @staticmethod
    def covers(collection: Collection) -> list[Item]:
        """Обложка коллекции: сначала снимки и ролики, документы - в последнюю очередь."""
        order = {"photo": 0, "video": 1, "audio": 2, "doc": 3}
        return sorted(collection.items, key=lambda item: order[item.kind])[:4]

    def mock_window(self) -> str:
        """Окно продукта на первом экране: настоящие миниатюры из демо-медиатеки."""
        text = self.text
        photos = [item for item in self.items if item.kind == "photo"][:4]
        tiles = [photos[0], photos[1], self.sample("audio"), photos[2], self.sample("doc"), photos[3]]
        cells = []
        for item in tiles:
            badge = f'<span class="len-badge">{self.clock(item.seconds)}</span>' if item.seconds else ""
            play = f'<span class="play">{self.icon("play")}</span>' if item.kind == "video" else ""
            cells.append(
                f'<li class="m-tile k-{item.kind}"><span class="m-thumb">{self.thumb_img(item, False)}{play}{badge}'
                f'</span><span class="m-name">{esc(item.title)}</span>'
                f'<span class="m-meta">{item.fmt} · {esc(self.size_text(len(item.data)))}</span></li>'
            )
        side = "".join(
            f'<li class="{"on" if kind == "photo" else ""}">{self.icon(kind)}<span>{esc(self.kind_name(kind))}</span></li>'
            for kind in KINDS
        )
        focus = self.sample("video")
        return (
            '<div class="mock" aria-hidden="true">'
            f'<div class="mock-top"><span class="mock-find">{self.icon("search")}{esc(text["search_placeholder"])}'
            f'</span><span class="mock-up">{self.icon("upload")}{esc(text["upload"])}</span></div>'
            f'<div class="mock-body"><ul class="mock-side">{side}</ul><ul class="mock-grid">{"".join(cells)}</ul></div>'
            f'<div class="mock-card"><span class="m-thumb">{self.thumb_img(focus, False)}'
            f'<span class="play">{self.icon("play")}</span></span><strong>{esc(focus.title)}</strong>'
            f'<span>{focus.fmt} · {focus.width} × {focus.height} · {self.clock(focus.seconds)}</span>'
            f'<span class="mock-share">{self.icon("link")}{esc(text["share_anyone"])}</span></div>'
            "</div>"
        )

    def page_home(self) -> None:
        names, text = self.skin.names, self.text
        brand = self.title
        align = " center" if self.skin.hero_align == "center" else ""
        hero = [
            f'<section class="{names["hero"]}{align}">',
            f'<div class="{names["wrap"]} hero-grid">',
            '<div class="hero-copy">',
            f'<p class="eyebrow">{esc(self.eyebrow)}</p>',
            f"<h1>{esc(self.hero_title)}</h1>",
            f'<p class="lead">{esc(self.hero_lead)}</p>',
            '<div class="actions">',
            self.button(text["cta_open"], self.app_url(), "primary large", "arrow"),
            self.button(text["cta_how"], "#how", "outline large"),
            "</div>",
            f'<p class="hero-note">{self.icon("shield")}<span>{esc(text["hero_note"])}</span></p>',
            "</div>",
            f'<div class="hero-visual">{self.mock_window()}</div>',
            "</div>",
            "</section>",
        ]
        formats = "".join(f"<li>{esc(name)}</li>" for name in text["formats"])
        strip = [f'<div class="formats"><div class="{names["wrap"]}"><p>{esc(text["formats_title"])}</p>'
                 f'<ul>{formats}</ul></div></div>']
        cards = []
        for kind in KINDS:
            item = self.sample(kind)
            cards.append(
                f'<li class="{names["card"]} type-card k-{kind}">'
                f'<a href="{self.library_url(kind)}"><span class="type-thumb">{self.thumb_img(item)}</span>'
                f'<span class="type-body"><span class="type-icon">{self.icon(kind)}</span>'
                f'<h3>{esc(self.kind_name(kind))}</h3><p>{esc(text["type_" + kind + "_text"])}</p>'
                f'<span class="more">{esc(text["type_browse"])} {esc(self.kind_name(kind).lower())}'
                f'{self.icon("arrow")}</span></span></a></li>'
            )
        types = self.section([self.section_head(text["types_eyebrow"], text["types_title"], text["types_lead"],
                                                "types-title", center=True),
                              f'<ul class="type-grid">{"".join(cards)}</ul>'], ident="features",
                             label="types-title")
        features = []
        snippets = (self.snippet_search(), self.snippet_preview(), self.snippet_share(), self.snippet_collections())
        for index, (eyebrow, title, body, points) in enumerate(text["features"]):
            flip = (index % 2 == 1) != self.skin.flip
            rows = "".join(f"<li>{self.icon('check')}<span>{esc(point)}</span></li>" for point in points)
            features.append(
                f'<div class="split{" flip" if flip else ""}"><div class="split-copy"><p class="eyebrow">'
                f'{esc(eyebrow)}</p><h2>{esc(title)}</h2><p>{esc(body)}</p><ul class="ticks">{rows}</ul></div>'
                f'<div class="split-art">{snippets[index]}</div></div>'
            )
        steps = "".join(
            f'<li><span class="step-n">{index + 1:02d}</span><h3>{esc(title)}</h3><p>{esc(body)}</p></li>'
            for index, (title, body) in enumerate(text["steps"])
        )
        points = "".join(
            f'<li><span class="icon-badge">{self.icon(icon)}</span><h3>{esc(title)}</h3><p>{esc(body)}</p></li>'
            for icon, (title, body) in zip(("lock", "eye", "shield", "download"), text["privacy_points"])
        )
        plans = []
        for index, (name, price, period, audience, perks) in enumerate(text["plans"]):
            popular = index == 1
            ribbon = f'<span class="ribbon">{esc(text["plan_popular"])}</span>' if popular else ""
            target = self.simple_url(self.urls.contact) if index == 2 else self.app_url()
            label = text["plan_talk"] if index == 2 else text["plan_try"]
            rows = "".join(f"<li>{self.icon('check')}<span>{esc(perk)}</span></li>" for perk in perks)
            per = f"<small>{esc(period)}</small>" if period else ""
            plans.append(
                f'<li class="plan{" popular" if popular else ""}">{ribbon}<h3>{esc(name)}</h3>'
                f'<p class="plan-for">{esc(audience)}</p><p class="price">{esc(price)}{per}</p>'
                f'<ul class="ticks">{rows}</ul>'
                + self.button(label, target, "primary full" if popular else "outline full") + "</li>"
            )
        faq = []
        for question, answer in [entry for _, group in text["faq"] for entry in group][:3]:
            faq.append(f'<details class="faq"><summary><span>{esc(question.format(brand=brand))}</span>'
                       f'{self.icon("chevron")}</summary><div class="answer">{esc(answer.format(brand=brand))}'
                       "</div></details>")
        body = [
            *hero, *strip, *types,
            *self.section(features, "features"),
            *self.section([self.section_head(text["steps_eyebrow"], text["steps_title"], "", "how-title", True),
                           f'<ol class="steps">{steps}</ol>'], "tinted", "how", "how-title"),
            *self.section([self.section_head(text["privacy_eyebrow"], text["privacy_title"],
                                             text["privacy_lead"].format(brand=brand), "privacy-title"),
                           f'<ul class="points">{points}</ul>'], "deep", "", "privacy-title"),
            *self.section([self.section_head(text["plans_eyebrow"], text["plans_title"], text["plans_lead"],
                                             "plans-title", True),
                           f'<ul class="plans">{"".join(plans)}</ul>'], "", "plans", "plans-title"),
            *self.section([f'<div class="faq-teaser"><h2 id="faq-title">{esc(text["faq_teaser_title"])}</h2>'
                           f'<div class="faq-list">{"".join(faq)}</div>'
                           f'<a class="more" href="{self.simple_url(self.urls.help)}">{esc(text["faq_teaser_more"])}'
                           f'{self.icon("arrow")}</a></div>'], "compact", "", "faq-title"),
            *self.band(),
        ]
        jsonld = json.dumps({
            "@context": "https://schema.org", "@type": "WebSite", "name": self.title, "url": self.absolute("/"),
            "description": text["description_home"].format(brand=brand),
        }, ensure_ascii=False)
        page = self.document("/", "", text["description_home"].format(brand=brand), body, "product", jsonld)
        self.add_page("/", page, self.newest)

    def band(self) -> list[str]:
        text = self.text
        return self.section([
            '<div class="cta-band">',
            f"<div><h2>{esc(text['band_title'])}</h2><p>{esc(text['band_text'])}</p></div>",
            self.button(text["cta_open"], self.app_url(), "accent large", "arrow"),
            "</div>",
        ], "compact")

    def snippet_search(self) -> str:
        text = self.text
        rows = []
        for item in [item for item in self.items if item.kind == "photo"][:3]:
            rows.append(f'<li>{self.thumb_img(item)}<span><b>{esc(item.title)}</b>'
                        f'<small>{item.fmt} · {esc(self.size_text(len(item.data)))}</small></span></li>')
        chips = "".join(f'<span class="{"on" if kind == "photo" else ""}">{esc(self.kind_name(kind))}</span>'
                        for kind in KINDS)
        word = self.sample("photo").title.split()[0].lower()
        return (f'<div class="snip snip-search" aria-hidden="true"><div class="snip-find">{self.icon("search")}'
                f'<span>{esc(word)}</span></div><div class="snip-chips">{chips}</div><ul>{"".join(rows)}</ul></div>')

    def snippet_preview(self) -> str:
        audio, video = self.sample("audio"), self.sample("video")
        return (f'<div class="snip snip-preview" aria-hidden="true"><div class="snip-video">{self.thumb_img(video)}'
                f'<span class="play">{self.icon("play")}</span><span class="len-badge">{self.clock(video.seconds)}'
                f'</span></div><div class="snip-audio">{self.thumb_img(audio)}<span><b>{esc(audio.title)}</b>'
                f"<small>{audio.fmt} · {self.clock(audio.seconds)}</small></span></div></div>")

    def snippet_share(self) -> str:
        text = self.text
        item = self.sample("doc")
        people = "".join(self.avatar(name) for name in self.people[:3])
        return (f'<div class="snip snip-share" aria-hidden="true"><p class="snip-title">{self.icon("share")}'
                f'<b>{esc(text["share_title"])}</b></p><p class="snip-file">{self.thumb_img(item)}<span>'
                f'{esc(item.title)}</span></p><div class="snip-link">{self.icon("link")}'
                f'<span>{esc(self.config.domain)}/…</span><b>{esc(text["share_copy"])}</b></div>'
                f'<div class="snip-people">{people}<span>{esc(text["access_comment"])}</span></div>'
                f'<p class="snip-row">{self.icon("clock")}<span>{esc(text["share_expiry"])}</span></p></div>')

    def snippet_collections(self) -> str:
        cards = []
        for collection in self.collections[:2]:
            thumbs = "".join(self.thumb_img(item) for item in self.covers(collection))
            cards.append(f'<li><span class="mosaic n{min(4, len(collection.items))}">{thumbs}</span>'
                         f"<b>{esc(collection.title)}</b>"
                         f"<small>{esc(self.count_text(len(collection.items), self.text['items_forms']))}</small></li>")
        return f'<div class="snip snip-coll" aria-hidden="true"><ul>{"".join(cards)}</ul></div>'

    # -- рабочая панель ----------------------------------------------------------

    def page_overview(self) -> None:
        names, text = self.skin.names, self.text
        stats = []
        for kind in KINDS:
            chosen = [item for item in self.items if item.kind == kind]
            stats.append(
                f'<li class="stat k-{kind}"><a href="{self.library_url(kind)}"><span class="icon-badge">'
                f'{self.icon(kind)}</span><span class="stat-n">{len(chosen)}</span>'
                f'<span class="stat-l">{esc(self.kind_name(kind))}</span>'
                f'<span class="stat-s">{esc(self.size_text(sum(len(item.data) for item in chosen)))}</span></a></li>'
            )
        actions = [
            f'<li><button class="quick" type="button" data-upload-open>{self.icon("upload")}<span><b>'
            f'{esc(text["action_upload"])}</b><small>{esc(text["action_upload_text"])}</small></span></button></li>',
            f'<li><a class="quick" href="{self.library_url()}">{self.icon("search")}<span><b>'
            f'{esc(text["action_search"])}</b><small>{esc(text["action_search_text"])}</small></span></a></li>',
            f'<li><a class="quick" href="{self.shared_url()}">{self.icon("users")}<span><b>'
            f'{esc(text["action_share"])}</b><small>{esc(text["action_share_text"])}</small></span></a></li>',
        ]
        recent = sorted(self.items, key=lambda item: item.moment, reverse=True)[:6]
        events = []
        for item in recent[:5]:
            if item.owner != "you":
                words = text["activity_shared"].format(who=item.owner, file=item.title)
            elif item.starred:
                words = text["activity_starred"].format(file=item.title)
            else:
                words = text["activity_added"].format(who=text["you"], file=item.title)
            events.append((item.moment, item.owner, words, self.file_url(item)))
        for collection in self.collections[:2]:
            words = text["activity_collection"].format(who=self.owner_name(collection.owner), name=collection.title)
            events.append((collection.moment + dt.timedelta(minutes=17), collection.owner, words,
                           self.collection_url(collection)))
        events.sort(key=lambda entry: entry[0], reverse=True)
        activity = "".join(
            f'<li>{self.avatar(owner)}<span><a href="{href}">{esc(words)}</a>'
            f'<time datetime="{moment.strftime("%Y-%m-%dT%H:%M")}">{esc(self.short_date(moment))}</time></span></li>'
            for moment, owner, words, href in events[:6]
        )
        body = [
            self.app_head(text["overview_title"], text["overview_lead"]),
            f'<ul class="stats">{"".join(stats)}</ul>',
            f'<section class="block-row" aria-labelledby="actions-title"><h2 id="actions-title">'
            f'{esc(text["overview_actions"])}</h2><ul class="quick-list">{"".join(actions)}</ul></section>',
            '<section class="block-row" aria-labelledby="recent-title" data-library>',
            f'<div class="row-head"><h2 id="recent-title">{esc(text["overview_recent"])}</h2>'
            f'<a class="more" href="{self.library_url()}">{esc(text["overview_all"])}{self.icon("arrow")}</a></div>',
            f'<ul class="{names["files"]}" data-files>{"".join(self.card(item) for item in recent)}</ul>',
            "</section>",
            '<div class="two-col">',
            f'<section class="block-row" aria-labelledby="coll-title"><div class="row-head"><h2 id="coll-title">'
            f'{esc(text["overview_collections"])}</h2><a class="more" href="{self.collections_url()}">'
            f'{esc(text["overview_all_collections"])}{self.icon("arrow")}</a></div>'
            f'<ul class="coll-grid compact">{"".join(self.collection_card(c, "h3") for c in self.collections[:2])}'
            "</ul></section>",
            f'<section class="block-row" aria-labelledby="act-title"><h2 id="act-title">'
            f'{esc(text["overview_activity"])}</h2><ol class="activity">{activity}</ol></section>',
            "</div>",
        ]
        page = self.app_document(self.app_url(), text["overview_title"],
                                 text["description_overview"].format(brand=self.title), "overview", body)
        self.add_page(self.app_url(), page, self.newest)

    def page_library(self, kind: str = "") -> None:
        text = self.text
        items = sorted([item for item in self.items if not kind or item.kind == kind],
                       key=lambda item: item.moment, reverse=True)
        title = self.kind_name(kind) if kind else text["app_all"]
        lead = text["library_lead_kind"].format(kind=self.kind_name(kind)) if kind else text["library_lead"]
        trail = [(text["app_library"], self.library_url()), (title, "")] if kind else None
        count = self.count_text(len(items), text["count_forms"])
        body = [
            self.app_head(title, lead, trail),
            f'<div class="library" data-library data-kind-page="{kind}">',
            *self.toolbar(kind),
            f'<p class="result-count" data-count aria-live="polite">{esc(count)}</p>',
            self.local_section(),
            *self.file_list(items),
            self.empty_state(),
            "</div>",
        ]
        address = self.library_url(kind)
        description = (text["description_kind"].format(kind=self.kind_name(kind), brand=self.title) if kind
                       else text["description_library"].format(brand=self.title))
        page = self.app_document(address, title, description, kind or "library", body)
        self.add_page(address, page, max(item.moment for item in items))

    def collection_card(self, collection: Collection, level: str = "h2") -> str:
        text = self.text
        thumbs = "".join(self.thumb_img(item) for item in self.covers(collection))
        meta = text["collection_meta"].format(n=self.count_text(len(collection.items), text["items_forms"]),
                                              date=self.short_date(collection.moment))
        members = "".join(self.avatar(name) for name in [collection.owner, *collection.members][:4])
        return (
            f'<li class="{self.skin.names["card"]} coll"><a href="{self.collection_url(collection)}">'
            f'<span class="mosaic n{min(4, len(collection.items))}">{thumbs}</span>'
            f'<span class="coll-body"><{level}>{esc(collection.title)}</{level}><span class="coll-blurb">'
            f'{esc(collection.blurb)}</span><span class="coll-meta">{esc(meta)}</span>'
            f'<span class="avatars">{members}</span></span></a></li>'
        )

    def page_collections(self) -> None:
        text = self.text
        body = [
            self.app_head(text["collections_title"], text["collections_lead"]),
            f'<ul class="coll-grid">{"".join(self.collection_card(c) for c in self.collections)}</ul>',
        ]
        address = self.collections_url()
        page = self.app_document(address, text["collections_title"],
                                 text["description_collections"].format(brand=self.title), "collections", body)
        self.add_page(address, page, self.collections[0].moment)

    def page_collection(self, collection: Collection) -> None:
        text = self.text
        members = "".join(self.avatar(name) for name in [collection.owner, *collection.members])
        address = self.collection_url(collection)
        share = self.action(text["collection_share"], "share", "outline",
                            f' data-share-page="{address}" data-share-label="{esc(collection.title)}"')
        extra = f'<div class="head-tools"><span class="avatars">{members}</span>{share}</div>'
        items = sorted(collection.items, key=lambda item: item.moment, reverse=True)
        body = [
            self.app_head(collection.title, collection.blurb,
                          [(text["app_collections"], self.collections_url()), (collection.title, "")], extra),
            '<div class="library" data-library data-kind-page="">',
            *self.toolbar("none"),
            f'<p class="result-count" data-count aria-live="polite">'
            f'{esc(self.count_text(len(items), text["count_forms"]))}</p>',
            *self.file_list(items),
            self.empty_state(),
            "</div>",
        ]
        description = text["description_collection"].format(name=collection.title, blurb=collection.blurb)
        page = self.app_document(address, collection.title, description, "collections", body)
        self.add_page(address, page, collection.moment)

    def page_shared(self) -> None:
        text = self.text
        incoming = [item for item in self.items if item.owner != "you"]
        mine = [item for item in self.items if item.owner == "you"]
        outgoing = Rng(self.config.seed, "shared").sample(mine, min(4, len(mine)))
        rng = Rng(self.config.seed, "shared-rows")
        accesses = (text["access_view"], text["access_comment"], text["access_edit"])

        def name_cell(item: Item) -> str:
            return (f'<td><a class="share-name" href="{self.file_url(item)}">{self.thumb_img(item)}'
                    f"<span><b>{esc(item.title)}</b><small>{item.fmt} · {esc(self.size_text(len(item.data)))}"
                    "</small></span></a></td>")

        rows_in = "".join(
            f"<tr>{name_cell(item)}<td>{self.avatar(item.owner)}{esc(item.owner)}</td>"
            f"<td>{esc(rng.choice(accesses))}</td><td>{esc(self.short_date(item.moment))}</td></tr>"
            for item in incoming
        )
        rows_out = []
        for item in outgoing:
            if rng.chance(0.4):
                who = f'{self.icon("link")}{esc(text["access_link"])}'
            else:
                who = "".join(self.avatar(name) for name in rng.sample(self.people[:6], 2))
            expires = (self.short_date(item.moment + dt.timedelta(days=rng.choice((14, 30, 60)))) if rng.chance(0.6)
                       else text["no_expiry"])
            rows_out.append(f"<tr>{name_cell(item)}<td>{who}</td><td>{esc(rng.choice(accesses[:2]))}</td>"
                            f"<td>{esc(expires)}</td></tr>")

        def table(ident: str, heads: tuple, rows: str) -> str:
            head = "".join(f'<th scope="col">{esc(cell)}</th>' for cell in heads)
            return (f'<section class="tab-panel" id="panel-{ident}" role="tabpanel" aria-labelledby="tab-{ident}" '
                    f'data-tab-panel><table class="share-table"><thead><tr>{head}</tr></thead><tbody>{rows}</tbody>'
                    "</table></section>")

        body = [
            self.app_head(text["shared_title"], text["shared_lead"]),
            f'<div class="tabs" role="tablist" aria-label="{esc(text["shared_title"])}" data-tabs>'
            f'<button type="button" role="tab" id="tab-in" aria-controls="panel-in" aria-selected="true">'
            f'{esc(text["shared_with"])}<span>{len(incoming)}</span></button>'
            f'<button type="button" role="tab" id="tab-out" aria-controls="panel-out" aria-selected="false">'
            f'{esc(text["shared_by"])}<span>{len(outgoing)}</span></button></div>',
            table("in", (text["col_name"], text["shared_from"], text["shared_access"], text["shared_date"]), rows_in),
            table("out", (text["col_name"], text["shared_to"], text["shared_access"], text["shared_expires"]),
                  "".join(rows_out)),
        ]
        address = self.shared_url()
        page = self.app_document(address, text["shared_title"], text["description_shared"].format(brand=self.title),
                                 "shared", body)
        self.add_page(address, page, self.newest)

    def stage(self, item: Item) -> str:
        """Большой просмотр файла на его странице."""
        src = "/" + self.media_path(item)
        if item.kind == "photo":
            return f'<img src="{src}" width="{item.width}" height="{item.height}" alt="{esc(item.title)}">'
        if item.kind == "video":
            return (f'<video controls preload="metadata" playsinline width="{item.width}" height="{item.height}" '
                    f'poster="/{self.thumb_path(item)}"><source src="{src}" type="video/mp4"></video>')
        if item.kind == "audio":
            return (f'<div class="audio-stage">{self.thumb_img(item, False)}<audio controls preload="metadata">'
                    f'<source src="{src}" type="audio/flac"></audio></div>')
        if item.excerpt:
            return f'<pre class="text-stage">{esc(item.excerpt)}</pre>'
        return (f'<figure class="page-stage">{self.thumb_img(item, False)}<figcaption>'
                f'{esc(self.text["page_of"].format(n=item.pages))}</figcaption></figure>')

    def page_file(self, item: Item) -> None:
        text, names = self.text, self.skin.names
        button = names["button"]
        facts = "".join(f"<div><dt>{esc(label)}</dt><dd>{esc(value)}</dd></div>" for label, value in self.facts(item))
        star = text["unstar"] if item.starred else text["star"]
        trail = [(text["app_library"], self.library_url()), (self.kind_name(item.kind), self.library_url(item.kind)),
                 (item.title, "")]
        side = (
            f'<aside class="file-side" data-file data-key="{item.key}" data-kind="{item.kind}" '
            f'data-starred="{1 if item.starred else 0}" data-info=\'{self.info(item)}\'>'
            '<div class="side-actions">'
            f'<a class="{button} primary" href="/{self.media_path(item)}" download="{esc(item.name)}">'
            f'{self.icon("download")}<span>{esc(text["download"])}</span></a>'
            + self.action(text["share"], "share", "outline", ' data-action="share"')
            + f'<button class="icon-btn star-toggle" type="button" data-star aria-pressed='
              f'"{"true" if item.starred else "false"}" aria-label="{esc(star)}">{self.icon("star")}</button>'
            "</div>"
            f'<dl class="facts">{facts}</dl>'
            "</aside>"
        )
        more = []
        if item.collection:
            others = [other for other in item.collection.items if other is not item][:4]
            if others:
                more = [f'<section class="block-row" aria-labelledby="more-title" data-library>'
                        f'<div class="row-head"><h2 id="more-title">{esc(text["file_more"])}: '
                        f'{esc(item.collection.title)}</h2><a class="more" href="{self.collection_url(item.collection)}">'
                        f'{esc(item.collection.title)}{self.icon("arrow")}</a></div>'
                        f'<ul class="{names["files"]}" data-files>{"".join(self.card(other) for other in others)}</ul>'
                        "</section>"]
        meta = f"{item.fmt} · {self.size_text(len(item.data))} · {self.long_date(item.moment)}"
        body = [
            self.app_head(item.title, meta, trail),
            f'<div class="file-layout"><div class="file-stage k-{item.kind}">{self.stage(item)}</div>{side}</div>',
            *more,
        ]
        address = self.file_url(item)
        description = text["description_file"].format(title=item.title, kind=self.kind_name(item.kind, True).lower(),
                                                      format=item.fmt, size=self.size_text(len(item.data)),
                                                      brand=self.title)
        page = self.app_document(address, item.title, description, item.kind, body)
        self.add_page(address, page, item.moment)

    # -- справка, компания, вход -------------------------------------------------

    def page_help(self) -> None:
        text = self.text
        brand = self.title
        groups, topics, questions = [], [], []
        for number, (topic, entries) in enumerate(text["faq"], start=1):
            ident = f"topic-{number}"
            topics.append(f'<li><a href="#{ident}">{esc(topic)}</a></li>')
            items = []
            for question, answer in entries:
                question, answer = question.format(brand=brand), answer.format(brand=brand)
                items.append(f'<details class="faq" data-faq><summary><span>{esc(question)}</span>'
                             f'{self.icon("chevron")}</summary><div class="answer">{esc(answer)}</div></details>')
                questions.append({"@type": "Question", "name": question,
                                  "acceptedAnswer": {"@type": "Answer", "text": answer}})
            groups.append(f'<section class="faq-group" data-faq-group aria-labelledby="{ident}">'
                          f'<h2 id="{ident}">{esc(topic)}</h2>{"".join(items)}</section>')
        keys = "".join(f"<li><kbd>{esc(key)}</kbd><span>{esc(label)}</span></li>" for key, label in text["shortcuts"])
        body = [
            *self.page_head(text["help_title"], text["help_lead"], [(text["help_title"], "")]),
            *self.section([
                '<div class="help-layout">',
                f'<aside class="help-aside"><h2 class="h-small">{esc(text["help_topics"])}</h2>'
                f'<ul class="topic-list">{"".join(topics)}</ul>'
                f'<div class="help-card"><h2 class="h-small">{esc(text["help_shortcuts"])}</h2>'
                f'<ul class="keys">{keys}</ul></div></aside>',
                '<div class="help-main">',
                f'<div class="help-search"><label for="help-q">{esc(text["help_search"])}</label>'
                f'<div class="find">{self.icon("search")}<input id="help-q" type="search" autocomplete="off" '
                f'placeholder="{esc(text["help_search_placeholder"])}" data-help-search></div></div>',
                *groups,
                f'<p class="help-empty" data-help-empty hidden>{esc(text["help_empty"])}</p>',
                f'<div class="cta-card"><div><h2>{esc(text["help_contact_title"])}</h2>'
                f'<p>{esc(text["help_contact_text"])}</p></div>'
                + self.button(text["help_contact_button"], self.simple_url(self.urls.contact), "primary", "mail")
                + "</div>",
                "</div>",
                "</div>",
            ], "compact"),
        ]
        jsonld = json.dumps({"@context": "https://schema.org", "@type": "FAQPage", "mainEntity": questions},
                            ensure_ascii=False)
        address = self.simple_url(self.urls.help)
        page = self.document(address, text["help_title"], text["description_help"].format(brand=brand), body,
                             "help", jsonld)
        self.add_page(address, page, self.founded)

    def page_about(self) -> None:
        text, names = self.text, self.skin.names
        brand = self.title
        story = "".join(f"<p>{esc(paragraph.format(brand=brand, year=self.year))}</p>"
                        for paragraph in text["about_story"])
        principles = "".join(
            f'<li class="{names["card"]}"><span class="icon-badge">{self.icon(icon)}</span><h3>{esc(title)}</h3>'
            f"<p>{esc(body)}</p></li>"
            for icon, (title, body) in zip(("sparkle", "layers", "shield", "cloud"), text["principles"])
        )
        collage = "".join(self.thumb_img(item) for item in [item for item in self.items if item.kind == "photo"][3:6])
        body = [
            *self.page_head(text["about_title"].format(brand=brand), text["about_lead"],
                            [(text["nav_about"], "")]),
            *self.section([f'<div class="about-grid"><div class="prose">{story}</div>'
                           f'<div class="collage" aria-hidden="true">{collage}</div></div>'], "compact"),
            *self.section([f'<h2 class="center-title">{esc(text["about_principles"])}</h2>'
                           f'<ul class="principles">{principles}</ul>'], "tinted"),
            *self.section([
                f'<div class="office"><div><h2>{esc(text["about_offices"])}</h2>'
                f'<p>{self.icon("pin")}<span>{esc(self.contacts["address"])}</span></p>'
                f'<p>{self.icon("mail")}<a href="mailto:{esc(self.contacts["email"])}">'
                f'{esc(self.contacts["email"])}</a></p>'
                + self.button(text["help_contact_button"], self.simple_url(self.urls.contact), "outline", "arrow")
                + f"</div>{self.office_map()}</div>"
            ], "compact"),
        ]
        address = self.simple_url(self.urls.about)
        page = self.document(address, text["about_title"].format(brand=brand),
                             text["description_about"].format(brand=brand), body, "about", self.org_jsonld())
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
                fill = park if (column, row) == green else "#ffffff"
                parts.append(
                    f'<rect x="{num(column * cell_x + 7)}" y="{num(row * cell_y + 7)}" '
                    f'width="{num(cell_x - 14)}" height="{num(cell_y - 14)}" rx="8" fill="{fill}"/>'
                )
        bend = rng.uniform(0.25, 0.75) * height
        parts.append(
            f'<path d="M-20,{num(bend)}C{num(width * 0.3)},{num(bend - 90)} {num(width * 0.6)},{num(bend + 110)} '
            f'{width + 20},{num(bend - 30)}" fill="none" stroke="{water}" stroke-width="30" stroke-linecap="round"/>'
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

        def row(icon: str, label: str, value: str) -> str:
            return f'<li><span class="icon-badge">{self.icon(icon)}</span><div><strong>{esc(label)}</strong>{value}</div></li>'

        rows = [row("pin", text["contact_office"], f"<span>{esc(contacts['address'])}</span>")]
        if contacts["phone"]:
            phone_link = "tel:" + re.sub(r"[^0-9+]", "", contacts["phone"])
            rows.append(row("phone", text["contact_phone"], f'<a href="{phone_link}">{esc(contacts["phone"])}</a>'))
        rows += [
            row("mail", text["contact_email"], f'<a href="mailto:{esc(contacts["email"])}">{esc(contacts["email"])}</a>'),
            row("clock", text["contact_hours"], f"<span>{esc(text['contact_hours_value'])}</span>"),
        ]
        details = "".join(rows)
        # Форма ничего не отправляет и честно говорит об этом после проверки полей.
        form = self.form(
            "contact",
            [("name", text["form_name"], "text", True), ("email", text["form_email"], "email", True),
             ("company", text["form_company"], "text", False), ("message", text["form_message"], "textarea", True)],
            text["form_contact_submit"], text["form_sent"].format(email=contacts["email"]),
        )
        body = [
            *self.page_head(text["contact_title"], text["contact_lead"], [(text["contact_title"], "")]),
            *self.section([
                '<div class="contact-layout">',
                f'<div><ul class="info-list">{details}</ul>{self.office_map()}</div>',
                f'<div class="form-card"><h2>{esc(text["contact_form_title"])}</h2>'
                f'<p class="demo-banner">{self.icon("info")}'
                f'<span>{esc(text["contact_demo_note"].format(email=contacts["email"]))}</span></p>{form}</div>',
                "</div>",
            ], "compact"),
        ]
        address = self.simple_url(self.urls.contact)
        page = self.document(address, text["contact_title"], text["description_contact"].format(brand=self.title),
                             body, "contact", self.org_jsonld())
        self.add_page(address, page, self.founded)

    def page_signin(self) -> None:
        text = self.text
        links = f'<a href="{self.app_url()}">{esc(text["signin_demo"])}</a>'
        art = "".join(self.thumb_img(item) for item in [item for item in self.items if item.kind == "photo"][:3])
        body = [
            '<section class="auth">',
            f'<div class="auth-art"><div class="auth-stack" aria-hidden="true">{art}</div>'
            f'<p class="auth-title">{esc(text["signin_side_title"])}</p><p>{esc(text["signin_side_text"])}</p></div>',
            '<div class="auth-panel"><div class="form-card">',
            f"<h1>{esc(text['signin_title'])}</h1>",
            f'<p class="lead">{esc(text["signin_lead"])}</p>',
            f'<p class="demo-banner">{self.icon("info")}<span>{esc(text["signin_demo_note"])}</span></p>',
            self.form("signin", [("email", text["form_email"], "email", True),
                                 ("password", text["form_password"], "password", True)],
                      text["signin_submit"], text["signin_note"], links=links),
            "</div></div>",
            "</section>",
        ]
        address = self.simple_url(self.urls.signin)
        page = self.document(address, text["signin_title"], text["description_signin"].format(brand=self.title),
                             body, "signin")
        self.add_page(address, page, self.founded)

    def page_legal(self, slug: str, title: str, sections: tuple) -> None:
        text = self.text
        fill = {"brand": self.title, "email": self.contacts["email"]}
        parts = [f'<p class="updated">{esc(text["legal_updated"])}: {esc(self.long_date(self.founded))}</p>']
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
            self.button(text["missing_app"], self.app_url(), "outline"),
            "</div>",
            "</div></section>",
        ]
        page = self.document("/404.html", text["missing_title"], text["missing_text"], body)
        self.add("404.html", page, self.founded)

    # -- сборка ----------------------------------------------------------------

    def build(self) -> dict[str, tuple[bytes, int]]:
        values = self.skin.values
        urls = self.urls
        self.render_media()
        # Пояснения в таблице стилей написаны по-русски и нужны только здесь, в
        # исходнике: в файл сайта они не попадают.
        style = re.sub(r"/\*.*?\*/\s*", "", STYLE.substitute(values), flags=re.DOTALL).encode("utf-8")
        naming = Rng(self.config.seed, "script")
        # Без «*» и «/»: удаление одной пары «*/» могло бы склеить новую и закрыть
        # комментарий раньше времени.
        banner = f"{re.sub(r'[*/]', '', self.title)} {naming.next() & 0xFFFFFFF:07x}"
        # Пояснения в сценарии тоже только для исходника: в файле остаётся лишь
        # первая строка-заголовок.
        first, _, rest = SCRIPT.partition("\n")
        source = first + "\n" + re.sub(r"^[ \t]*/\*(?:[^*]|\*(?!/))*\*/[ \t]*\n", "", rest, flags=re.MULTILINE)
        script = (
            source.replace("__BANNER__", banner)
            .replace("__FLAG__", self.skin.flag)
            .replace("__DOC__", naming.choice(("dom", "docu", "dd", "ownerDoc")))
            .encode("utf-8")
        )
        sprite = self.sprite()
        self.sprite_url = f"/{urls.assets}/{urls.icons}.{hashlib.sha256(sprite).hexdigest()[:8]}.svg"
        self.add(self.sprite_url.lstrip("/"), sprite, self.founded)
        self.style_url = f"/{urls.assets}/{urls.style}.{hashlib.sha256(style).hexdigest()[:8]}.css"
        self.script_url = f"/{urls.assets}/{urls.script}.{hashlib.sha256(script).hexdigest()[:8]}.js"
        for attempt in range(16):
            social = cached((self.config.seed, "social", self.skin.palette, self.skin.emblem, attempt),
                            lambda: self.og_image(attempt))
            if not SUSPICIOUS.search(social):
                break
        # Хеш в адресе картинки - от её настроек, а не от байтов PNG: сжатие zlib
        # на разных системах может давать разные байты (и тогда другую попытку
        # выше), а адрес стоит на каждой странице и должен быть везде одинаковым.
        drawn = f"{GENERATOR_REVISION}|{self.config.seed}|{self.skin.palette}|{self.skin.emblem}"
        self.social_url = f"/{urls.assets}/{urls.social}.{hashlib.sha256(drawn.encode()).hexdigest()[:8]}.png"
        self.add(self.style_url.lstrip("/"), style, self.founded)
        self.add(self.script_url.lstrip("/"), script, self.founded)
        self.add(self.social_url.lstrip("/"), social, self.founded)
        for item in self.items:
            self.add(self.media_path(item), item.data, item.moment)
            if item.kind != "photo":
                self.add(self.thumb_path(item), item.thumb, item.moment)

        self.page_home()
        self.page_overview()
        self.page_library()
        for kind in KINDS:
            self.page_library(kind)
        self.page_collections()
        for collection in self.collections:
            self.page_collection(collection)
        self.page_shared()
        for item in self.items:
            self.page_file(item)
        self.page_help()
        self.page_about()
        self.page_contact()
        self.page_signin()
        self.page_legal(urls.privacy, self.text["privacy_page"], self.text["privacy"])
        self.page_legal(urls.terms, self.text["terms_page"], self.text["terms"])
        self.page_404()

        # Сайт не индексируется: у каждой страницы метка noindex, а Nginx
        # добавляет X-Robots-Tag к любому ответу сайта. robots.txt обход не
        # запрещает намеренно: поисковик, которому закрыт адрес, не видит noindex
        # и может показать голую ссылку, если на сайт сослались где-то ещё.
        self.add("robots.txt", "User-agent: *\nDisallow:\n", self.founded)
        ground, accent, motif = values["primary"], values["accent"], self.skin.emblem
        self.add("favicon.svg", emblem_svg(motif, ground, "#ffffff", accent), self.founded)
        ico, touch = cached(("icons", motif, ground, accent), lambda: icon_files(motif, ground, accent))
        self.add("favicon.ico", ico, self.founded)
        self.add("apple-touch-icon.png", touch, self.founded)

        for path in self.files:
            if conflicts(path, self.config.reserved):
                raise SiteError(f"адрес сайта /{path} пересекается с путём XHTTP")
        return self.files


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
    kinds = ", ".join(f"{kind}: {sum(1 for item in site.items if item.kind == kind)}" for kind in KINDS)
    print(f"Файлов в медиатеке: {len(site.items)} ({kinds}), коллекций: {len(site.collections)}")
    print(f"Страниц: {pages}, файлов сайта: {len(files)}, объём: {size // 1024} КБ")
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
