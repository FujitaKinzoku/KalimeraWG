"""Снимок вывода терминала (текст с цветовыми кодами ANSI) в самостоятельный SVG.

Каждый символ стоит в своей ячейке: отрезки текста привязаны к столбцу и
растянуты на нужную ширину, а линии рамок, отметки, кружки и шкала хода
нарисованы фигурами. Поэтому колонки не расходятся, каким бы моноширинным шрифтом ни
показал картинку браузер.
"""

from __future__ import annotations

import re
from xml.sax.saxutils import escape

MONO = 'ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, "Liberation Mono", "DejaVu Sans Mono", monospace'
SGR = re.compile(r"\x1b\[([0-9;]*)m")
OTHER = re.compile(r"\x1b\[[0-9;?]*[A-Za-ln-z]")

BACKGROUND, BORDER, BAR = "#0d1117", "#30363d", "#161b22"
DEFAULT = "#e6edf3"
COLORS = {
    30: "#484f58", 31: "#ff7b72", 32: "#3fb950", 33: "#d29922", 34: "#58a6ff", 35: "#bc8cff", 36: "#39c5cf",
    37: "#f0f6fc", 90: "#8b949e", 91: "#ffa198", 92: "#56d364", 93: "#e3b341", 94: "#79c0ff", 95: "#d2a8ff",
    96: "#56d4dd", 97: "#ffffff",
}
# Линии рамок: какие половины ячейки заняты (лево, право, верх, низ) и толщина.
BOX = {
    "─": (1, 1, 0, 0, 1.0), "━": (1, 1, 0, 0, 2.0), "│": (0, 0, 1, 1, 1.0),
    "┌": (0, 1, 0, 1, 1.0), "┐": (1, 0, 0, 1, 1.0), "└": (0, 1, 1, 0, 1.0), "┘": (1, 0, 1, 0, 1.0),
    "├": (0, 1, 1, 1, 1.0), "┤": (1, 0, 1, 1, 1.0), "┬": (1, 1, 0, 1, 1.0), "┴": (1, 1, 1, 0, 1.0),
    "┼": (1, 1, 1, 1, 1.0),
}
SHAPES = set(BOX) | {"●", "○", "▌", "✓", "█", "░", "▶", "◆"}


def parse(line: str) -> list[tuple[str, str, bool]]:
    """Строка в ячейки: (символ, цвет, жирный)."""
    cells: list[tuple[str, str, bool]] = []
    color, bold, position = DEFAULT, False, 0
    line = OTHER.sub("", line)
    for match in SGR.finditer(line):
        cells.extend((char, color, bold) for char in line[position:match.start()])
        position = match.end()
        for code in (int(value) if value else 0 for value in match.group(1).split(";")):
            if code == 0:
                color, bold = DEFAULT, False
            elif code == 1:
                bold = True
            elif code == 22:
                bold = False
            elif code == 39:
                color = DEFAULT
            elif code in COLORS:
                color = COLORS[code]
    cells.extend((char, color, bold) for char in line[position:])
    return cells


def render(text: str, title: str, width: int, columns: int, label: str = "") -> str:
    """SVG шириной width пикселей для вывода в columns столбцов.

    Строка длиннее columns продолжается со следующей строки с того же знака, как
    её показывает терминал: так печатают программы, которые сами строки не переносят.
    """
    lines: list[list[tuple[str, str, bool]]] = []
    for line in text.rstrip("\n").split("\n"):
        cells = parse(line)
        while len(cells) > columns:
            lines.append(cells[:columns])
            cells = cells[columns:]
        lines.append(cells)
    pad = 16 if width >= 600 else 10
    cell = (width - 2 * pad) / columns
    size = round(cell / 0.6, 2)
    row = round(size * 1.42, 2)
    bar = 30 if width >= 600 else 26
    top = bar + 14
    height = int(top + len(lines) * row + 12)
    out: list[str] = []

    def stroke(x1: float, y1: float, x2: float, y2: float, color: str, weight: float) -> None:
        out.append(f'<path d="M{x1:.2f},{y1:.2f} L{x2:.2f},{y2:.2f}" stroke="{color}" stroke-width="{weight:g}" fill="none"/>')

    for index, cells in enumerate(lines):
        y0 = top + index * row
        middle, base = y0 + row / 2, y0 + row * 0.72
        column = 0
        while column < len(cells):
            char, color, bold = cells[column]
            x = pad + column * cell
            if char == " ":
                column += 1
                continue
            if char in ("─", "━"):
                last = column
                while last + 1 < len(cells) and cells[last + 1] == cells[column]:
                    last += 1
                stroke(x, middle, pad + (last + 1) * cell, middle, color, BOX[char][4])
                column = last + 1
                continue
            if char in BOX:
                left, right, up, down, weight = BOX[char]
                center = x + cell / 2
                if left or right:
                    stroke(x if left else center, middle, x + cell if right else center, middle, color, weight)
                if up or down:
                    stroke(center, y0 if up else middle, center, y0 + row if down else middle, color, weight)
                column += 1
                continue
            if char in ("●", "○"):
                radius = cell * 0.42
                fill = color if char == "●" else "none"
                out.append(f'<circle cx="{x + cell / 2:.2f}" cy="{middle:.2f}" r="{radius:.2f}" fill="{fill}" '
                           f'stroke="{color}" stroke-width="1.2"/>')
                column += 1
                continue
            if char == "▌":
                out.append(f'<rect x="{x:.2f}" y="{y0 + row * 0.12:.2f}" width="{cell / 2:.2f}" '
                           f'height="{row * 0.76:.2f}" fill="{color}"/>')
                column += 1
                continue
            if char == "✓":
                out.append(f'<path d="M{x + cell * 0.1:.2f},{middle:.2f} L{x + cell * 0.42:.2f},{middle + row * 0.2:.2f} '
                           f'L{x + cell * 0.95:.2f},{middle - row * 0.24:.2f}" stroke="{color}" stroke-width="1.5" '
                           f'fill="none" stroke-linecap="round" stroke-linejoin="round"/>')
                column += 1
                continue
            if char in ("█", "░"):
                # шкала хода: заполненная часть сплошная, остаток - тем же цветом, но бледный
                last = column
                while last + 1 < len(cells) and cells[last + 1] == cells[column]:
                    last += 1
                shade = "" if char == "█" else ' fill-opacity="0.3"'
                out.append(f'<rect x="{x:.2f}" y="{y0 + row * 0.12:.2f}" width="{(last + 1 - column) * cell:.2f}" '
                           f'height="{row * 0.76:.2f}" fill="{color}"{shade}/>')
                column = last + 1
                continue
            if char == "▶":
                out.append(f'<path d="M{x + cell * 0.1:.2f},{middle - row * 0.25:.2f} L{x + cell * 0.95:.2f},{middle:.2f} '
                           f'L{x + cell * 0.1:.2f},{middle + row * 0.25:.2f} z" fill="{color}"/>')
                column += 1
                continue
            if char == "◆":
                out.append(f'<path d="M{x + cell / 2:.2f},{middle - row * 0.27:.2f} L{x + cell * 0.97:.2f},{middle:.2f} '
                           f'L{x + cell / 2:.2f},{middle + row * 0.27:.2f} L{x + cell * 0.03:.2f},{middle:.2f} z" '
                           f'fill="{color}"/>')
                column += 1
                continue
            # отрезок текста одного вида до двух пробелов подряд или до фигуры
            last = column
            while last + 1 < len(cells):
                following = cells[last + 1]
                if following[1:] != (color, bold) or following[0] in SHAPES:
                    break
                if following[0] == " " and (last + 2 >= len(cells) or cells[last + 2][0] == " "):
                    break
                last += 1
            piece = "".join(item[0] for item in cells[column:last + 1])
            weight = ' font-weight="700"' if bold else ""
            fill = "" if color == DEFAULT else f' fill="{color}"'
            length = f' textLength="{len(piece) * cell:.2f}" lengthAdjust="spacingAndGlyphs"' if len(piece) > 1 else ""
            out.append(f'<text x="{x:.2f}" y="{base:.2f}"{fill}{weight}{length}>{escape(piece)}</text>')
            column = last + 1

    dots = "".join(f'<circle cx="{pad + 6 + index * 16}" cy="{bar / 2}" r="4.5" fill="#484f58"/>' for index in range(3))
    title_size = 12 if width >= 600 else 11
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" '
        f'role="img" aria-labelledby="title">\n'
        f'  <title id="title">{escape(label or title)}</title>\n'
        f'  <style>text {{ font-family: {MONO}; font-size: {size}px; fill: {DEFAULT}; white-space: pre; }} '
        f'.bar {{ font-size: {title_size}px; fill: #8b949e; }}</style>\n'
        f'  <rect x="0.5" y="0.5" width="{width - 1}" height="{height - 1}" rx="10" fill="{BACKGROUND}" stroke="{BORDER}"/>\n'
        f'  <path d="M0.5,{bar} L{width - 0.5},{bar}" stroke="{BORDER}" fill="none"/>\n'
        f'  <path d="M10.5,0.5 H{width - 10.5} A10,10 0 0 1 {width - 0.5},10.5 V{bar} H0.5 V10.5 A10,10 0 0 1 10.5,0.5 z" fill="{BAR}"/>\n'
        f'  {dots}\n'
        f'  <text x="{width / 2}" y="{bar / 2 + 4}" text-anchor="middle" class="bar">{escape(title)}</text>\n'
        f'  ' + "\n  ".join(out) + "\n</svg>\n"
    )
