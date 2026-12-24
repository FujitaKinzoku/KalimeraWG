"""Общие средства для схем главной страницы: текст с переносом, блоки, линии, легенда.

Схемы - самостоятельные SVG без внешних ресурсов. Цвета берутся из палитры
GitHub и переключаются по теме браузера запросом prefers-color-scheme, поэтому
один файл читается и на светлой, и на тёмной странице.
"""

from __future__ import annotations

from xml.sax.saxutils import escape

FONT = '-apple-system, BlinkMacSystemFont, "Segoe UI", "Noto Sans", Helvetica, Arial, sans-serif'

# (имя класса, свойства в светлой теме, свойства в тёмной теме)
PALETTE = (
    ("bg", "fill:#ffffff;stroke:#d0d7de", "fill:#0d1117;stroke:#30363d"),
    ("zone", "fill:#f6f8fa;stroke:#d8dee4", "fill:#151b23;stroke:#30363d"),
    ("node", "fill:#ffffff;stroke:#afb8c1;stroke-width:1.5", "fill:#161b22;stroke:#3d444d"),
    ("core", "fill:#ddf4ff;stroke:#0969da;stroke-width:2", "fill:#121d2f;stroke:#4493f8"),
    ("exit", "fill:#dafbe1;stroke:#1a7f37;stroke-width:2", "fill:#12261e;stroke:#3fb950"),
    ("cold", "fill:#ffffff;stroke:#1a7f37;stroke-width:2;stroke-dasharray:7 5", "fill:#0d1117;stroke:#3fb950"),
    ("res", "fill:#fff8c5;stroke:#9a6700;stroke-width:1.5", "fill:#272115;stroke:#d29922"),
    ("opt", "fill:#fbefff;stroke:#8250df;stroke-width:1.5;stroke-dasharray:5 4", "fill:#1f1630;stroke:#a371f7"),
    ("ctl", "fill:#fff1e5;stroke:#bc4c00;stroke-width:1.5", "fill:#2a1a0c;stroke:#f0883e"),
    ("bad", "fill:#ffebe9;stroke:#cf222e;stroke-width:1.5", "fill:#2c1416;stroke:#f85149"),
    ("head", "fill:#eaeef2;stroke:#d0d7de", "fill:#1c2128;stroke:#30363d"),
    ("t-title", "fill:#1f2328;font-size:19px;font-weight:600", "fill:#f0f6fc"),
    ("t-sub", "fill:#59636e;font-size:13.5px", "fill:#9198a1"),
    ("t-zone", "fill:#59636e;font-size:11.5px;font-weight:600;letter-spacing:1px", "fill:#9198a1"),
    ("t-name", "fill:#1f2328;font-size:15px;font-weight:600", "fill:#f0f6fc"),
    ("t-det", "fill:#59636e;font-size:12.5px", "fill:#9198a1"),
    ("t-txt", "fill:#1f2328;font-size:12.5px", "fill:#e6edf3"),
    ("t-lab", "fill:#59636e;font-size:12px;font-weight:600", "fill:#9198a1"),
    ("t-cmd", "fill:#1f2328;font-size:12.5px;font-weight:600;font-family:ui-monospace, SFMono-Regular, Menlo, Consolas, monospace", "fill:#f0f6fc"),
    ("t-num", "fill:#ffffff;font-size:11.5px;font-weight:700", "fill:#0d1117"),
    ("num", "fill:#59636e", "fill:#9198a1"),
    ("t-main", "fill:#0969da;font-size:12px;font-weight:600", "fill:#4493f8"),
    ("t-tun", "fill:#1a7f37;font-size:12px;font-weight:600", "fill:#3fb950"),
    ("t-res", "fill:#9a6700;font-size:12px;font-weight:600", "fill:#d29922"),
    ("t-opt", "fill:#8250df;font-size:12px;font-weight:600", "fill:#a371f7"),
    ("t-ctl", "fill:#bc4c00;font-size:12px;font-weight:600", "fill:#f0883e"),
    ("t-bad", "fill:#cf222e;font-size:12px;font-weight:600", "fill:#f85149"),
    ("l-main", "stroke:#0969da", "stroke:#4493f8"),
    ("l-tun", "stroke:#1a7f37", "stroke:#3fb950"),
    ("l-cold", "stroke:#1a7f37;stroke-dasharray:7 5", "stroke:#3fb950"),
    ("l-res", "stroke:#9a6700;stroke-dasharray:2 6", "stroke:#d29922"),
    ("l-opt", "stroke:#8250df;stroke-dasharray:5 5", "stroke:#a371f7"),
    ("l-ctl", "stroke:#bc4c00", "stroke:#f0883e"),
    ("l-ctld", "stroke:#bc4c00;stroke-dasharray:4 4", "stroke:#f0883e"),
    ("l-plain", "stroke:#59636e", "stroke:#9198a1"),
    ("l-bad", "stroke:#cf222e;stroke-dasharray:6 5", "stroke:#f85149"),
    ("l-idle", "stroke:#afb8c1;stroke-dasharray:3 6", "stroke:#484f58"),
    ("h-main", "fill:#0969da", "fill:#4493f8"),
    ("h-tun", "fill:#1a7f37", "fill:#3fb950"),
    ("h-cold", "fill:#1a7f37", "fill:#3fb950"),
    ("h-res", "fill:#9a6700", "fill:#d29922"),
    ("h-opt", "fill:#8250df", "fill:#a371f7"),
    ("h-ctl", "fill:#bc4c00", "fill:#f0883e"),
    ("h-ctld", "fill:#bc4c00", "fill:#f0883e"),
    ("h-plain", "fill:#59636e", "fill:#9198a1"),
    ("b-run", "fill:#1a7f37", "fill:#3fb950"),
    ("b-open", "fill:#dafbe1;stroke:#1a7f37;stroke-width:1.5", "fill:#12261e;stroke:#3fb950"),
    ("b-slow", "fill:#fff8c5;stroke:#9a6700;stroke-width:1.5", "fill:#272115;stroke:#d29922"),
    ("core-chip", "fill:#ddf4ff;stroke:#0969da;stroke-width:1.5", "fill:#121d2f;stroke:#4493f8"),
    ("t-on", "fill:#ffffff;font-size:12px;font-weight:600", "fill:#0d1117"),
    ("halo", "paint-order:stroke;stroke:#f6f8fa;stroke-width:4px", "stroke:#151b23"),
    ("t-chip", "fill:#1f2328;font-size:12.5px", "fill:#e6edf3"),
    ("t-lane", "fill:#1f2328;font-size:13px;font-weight:600", "fill:#f0f6fc"),
    ("b-bad", "fill:#ffebe9;stroke:#cf222e;stroke-width:1.5;stroke-dasharray:6 5", "fill:#2c1416;stroke:#f85149"),
    ("dot-ctl", "fill:#bc4c00;stroke:#ffffff;stroke-width:1.5", "fill:#f0883e;stroke:#0d1117"),
    ("tick", "stroke:#afb8c1;stroke-width:1;stroke-dasharray:2 4", "stroke:#484f58"),
)

SIZES = {"t-on": 12, "t-chip": 12.5, "t-lane": 13, "t-cmd": 12.5, "t-num": 11.5, "t-title": 19, "t-sub": 13.5, "t-zone": 11.5, "t-name": 15, "t-det": 12.5, "t-txt": 12.5,
         "t-lab": 12, "t-main": 12, "t-tun": 12, "t-res": 12, "t-opt": 12, "t-ctl": 12, "t-bad": 12}
BOLD = {"t-on", "t-lane", "t-cmd", "t-num", "t-title", "t-zone", "t-name", "t-lab", "t-main", "t-tun", "t-res", "t-opt", "t-ctl", "t-bad"}
ARROWS = ("main", "tun", "cold", "res", "opt", "ctl", "ctld", "plain")


def text_width(text: str, size: float, bold: bool = False) -> float:
    """Примерная ширина строки в пикселях для системного шрифта без засечек."""
    total = 0.0
    for char in text:
        if char == " ":
            factor = 0.28
        elif char in "ilI.,:;'|!·":
            factor = 0.27
        elif char in "fjtr()[]-–/":
            factor = 0.36
        elif char in "mwMWЖШЩЮМжшщюмыЫФф":
            factor = 0.84
        elif char.isdigit():
            factor = 0.57
        elif char.isupper():
            factor = 0.66
        else:
            factor = 0.55
        total += factor
    return total * size * (1.05 if bold else 1.0)


def wrap(text: str, width: float, size: float, bold: bool = False) -> list[str]:
    """Перенос по словам под заданную ширину; явный перенос - символ новой строки."""
    lines: list[str] = []
    for paragraph in text.split("\n"):
        current = ""
        for word in paragraph.split(" "):
            candidate = f"{current} {word}".strip()
            if current and text_width(candidate, size, bold) > width:
                lines.append(current)
                current = word
            else:
                current = candidate
        lines.append(current)
    return lines


class Svg:
    def __init__(self, width: int, height: int, title: str, desc: str) -> None:
        self.width, self.height, self.title, self.desc = width, height, title, desc
        self.parts: list[str] = []

    # --- текст ---
    def text(self, x: float, y: float, value: str, cls: str = "t-det", anchor: str = "start") -> None:
        extra = "" if anchor == "start" else f' text-anchor="{anchor}"'
        self.parts.append(f'<text x="{x:g}" y="{y:g}" class="{cls}"{extra}>{escape(value)}</text>')

    def block(self, x: float, y: float, value: str, width: float, cls: str = "t-det",
              anchor: str = "start", leading: float = 1.32) -> float:
        """Текст с переносом; возвращает y следующей строки."""
        size = SIZES[cls]
        for line in wrap(value, width, size, cls in BOLD):
            self.text(x, y, line, cls, anchor)
            y += size * leading
        return y

    def lines_of(self, value: str, width: float, cls: str) -> int:
        return len(wrap(value, width, SIZES[cls], cls in BOLD))

    # --- фигуры ---
    def rect(self, x: float, y: float, w: float, h: float, cls: str, rx: float = 8) -> None:
        self.parts.append(f'<rect x="{x:g}" y="{y:g}" width="{w:g}" height="{h:g}" rx="{rx:g}" class="{cls}"/>')

    def zone(self, x: float, y: float, w: float, h: float, label: str) -> None:
        self.rect(x, y, w, h, "zone", 10)
        self.text(x + 12, y + 19, label, "t-zone")

    def box(self, x: float, y: float, w: float, h: float, cls: str, name: str, detail: str = "",
            align: str = "middle", pad: float = 10) -> None:
        """Блок с названием и пояснением; текст выравнивается по вертикали в блоке."""
        self.rect(x, y, w, h, cls)
        inner = w - 2 * pad
        name_lines = wrap(name, inner, SIZES["t-name"], True)
        detail_lines = wrap(detail, inner, SIZES["t-det"]) if detail else []
        total = len(name_lines) * 19 + len(detail_lines) * 16.5
        cursor = y + (h - total) / 2 + 14.5
        tx = x + w / 2 if align == "middle" else x + pad
        for line in name_lines:
            self.text(tx, cursor, line, "t-name", align)
            cursor += 19
        cursor -= 1.5
        for line in detail_lines:
            self.text(tx, cursor, line, "t-det", align)
            cursor += 16.5

    def line(self, points: list[tuple[float, float]], kind: str, arrow: bool = True, width: float = 2.2,
             both: bool = False) -> None:
        path = " ".join(f"{'M' if index == 0 else 'L'}{x:g},{y:g}" for index, (x, y) in enumerate(points))
        marker = f' marker-end="url(#a-{kind})"' if arrow else ""
        if both:
            marker += f' marker-start="url(#a-{kind})"'
        self.parts.append(f'<path d="{path}" class="l l-{kind}" stroke-width="{width:g}"{marker}/>')

    def dot(self, x: float, y: float, cls: str = "dot-ctl", r: float = 5) -> None:
        self.parts.append(f'<circle cx="{x:g}" cy="{y:g}" r="{r:g}" class="{cls}"/>')

    def number(self, x: float, y: float, value: int) -> None:
        """Номер шага в кружке."""
        self.dot(x, y, "num", 9)
        self.text(x, y + 4, str(value), "t-num", "middle")

    def note(self, x: float, y: float, w: float, name: str, body: str, cls: str = "node", h: float | None = None) -> float:
        """Блок-пояснение: название и текст с переносом. Возвращает нижний край."""
        lines = self.lines_of(body, w - 24, "t-det")
        names = self.lines_of(name, w - 24, "t-name")
        height = h if h is not None else 16 + names * 19 + lines * 16.5 + 3
        self.rect(x, y, w, height, cls)
        cursor = y + 24
        for line in wrap(name, w - 24, SIZES["t-name"], True):
            self.text(x + 12, cursor, line, "t-name")
            cursor += 19
        self.block(x + 12, cursor - 1, body, w - 24, "t-det")
        return y + height

    def note_height(self, w: float, name: str, body: str) -> float:
        return 16 + self.lines_of(name, w - 24, "t-name") * 19 + self.lines_of(body, w - 24, "t-det") * 16.5 + 3

    def legend(self, x: float, y: float, items: list[tuple[str, str]], gap: float = 18, max_x: float | None = None,
               row: float = 20) -> float:
        """Легенда: (вид линии, подпись). Переносится на следующую строку у правого края.

        Вид - имя линии, «dot» (точка), «num:N» (номер в кружке) или «box:КЛАСС» (блок).
        """
        start = x
        limit = max_x if max_x is not None else self.width - 16
        for kind, label in items:
            needed = 30 + text_width(label, 12.5) + gap
            if x > start and x + needed - gap > limit:
                x, y = start, y + row
            if kind.startswith("dot"):
                self.dot(x + 11, y - 4)
            elif kind.startswith("num:"):
                self.number(x + 11, y - 4, int(kind[4:]))
            elif kind.startswith("box:"):
                self.rect(x, y - 11, 22, 13, kind[4:], 3)
            else:
                self.line([(x, y - 4), (x + 22, y - 4)], kind, arrow=False)
            self.text(x + 30, y, label, "t-det")
            x += needed
        return y + row

    # --- вывод ---
    def render(self) -> str:
        light = "\n".join(f"    .{name} {{ {style.replace(';', '; ')}; }}" for name, style, _ in PALETTE)
        dark = "\n".join(f"      .{name} {{ {style.replace(';', '; ')}; }}" for name, _, style in PALETTE)
        markers = "".join(
            f'<marker id="a-{kind}" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="7" markerHeight="7" '
            f'orient="auto-start-reverse"><path d="M0,0.8 L9.5,5 L0,9.2 z" class="h-{kind}"/></marker>'
            for kind in ARROWS
        )
        body = "\n  ".join(self.parts)
        return (
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{self.width}" height="{self.height}" '
            f'viewBox="0 0 {self.width} {self.height}" role="img" aria-labelledby="title desc">\n'
            f'  <title id="title">{escape(self.title)}</title>\n'
            f'  <desc id="desc">{escape(self.desc)}</desc>\n'
            f"  <style>\n    text {{ font-family: {FONT}; }}\n"
            f"    .l {{ fill: none; stroke-linecap: round; stroke-linejoin: round; }}\n"
            f"{light}\n    @media (prefers-color-scheme: dark) {{\n{dark}\n    }}\n  </style>\n"
            f"  <defs>{markers}</defs>\n"
            f'  <rect x="0.5" y="0.5" width="{self.width - 1}" height="{self.height - 1}" rx="10" class="bg"/>\n'
            f"  {body}\n</svg>\n"
        )
