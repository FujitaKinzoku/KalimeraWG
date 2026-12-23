"""Сайт в корне FRONT: сборщик, настройки установщика, Nginx и проверки.

Без сайта FRONT отвечал 404 на всё, кроме пути XHTTP, и домен с настоящим
сертификатом выглядел заглушкой. Сборщик проверяется как программа (одинаковые
настройки дают один и тот же сайт, разные - разные, все ссылки ведут на
существующие файлы, путь XHTTP сайту недоступен, сайт закрыт от индексации),
файлы медиатеки - как настоящие файлы (видео декодируется собственным
мини-декодером H.264 в те же кадры, что нарисовал сборщик, звук - декодером FLAC
в те же отсчёты, у PDF верная таблица смещений), а конфигурация Nginx - на
настоящем nginx, когда он есть в окружении: страницы, типы файлов, сжатие, кэш,
своя страница 404, заголовки и нетронутый путь XHTTP.
"""

from __future__ import annotations

import base64
import functools
import gzip
import hashlib
import http.client
import http.server
import importlib.util
import json
import math
import os
import re
import shlex
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import xml.etree.ElementTree as ElementTree
import zlib
from html.parser import HTMLParser
from pathlib import Path
from unittest import mock

import jinja2
import yaml

ROOT = Path(__file__).parents[1]
GENERATOR_PATH = ROOT / "roles" / "front" / "files" / "kalimera-front-site.py"
DEPLOY_PATH = ROOT / "scripts" / "lib" / "interactive_deploy.py"
FRONT_DEFAULTS = ROOT / "roles" / "front" / "defaults" / "main.yml"
FRONT_TASKS = ROOT / "roles" / "front" / "tasks" / "main.yml"
NGINX_TEMPLATE = ROOT / "roles" / "front" / "templates" / "nginx-front.conf.j2"
AWG_HEALTH = ROOT / "roles" / "health" / "templates" / "awg-health.sh.j2"
SELF_HEAL = ROOT / "roles" / "health" / "templates" / "awg-self-heal.sh.j2"
INTEGRITY = ROOT / "roles" / "operations" / "templates" / "awg-managed-integrity.sh.j2"
CASCADE = ROOT / "roles" / "cascade_check" / "templates" / "cascade-check.sh.j2"
GATEWAY = ROOT / "roles" / "security" / "templates" / "kalimera-admin-command.sh.j2"


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


SITE = load("kalimera_front_site", GENERATOR_PATH)
DEPLOY = load("interactive_deploy_front_site", DEPLOY_PATH)

SEEDS = tuple(hashlib.sha256(f"seed-{index}".encode()).hexdigest()[:32] for index in range(10))
XHTTP_PATH = "/verified-allowlist-path"
BINARY = (".png", ".ico", ".mp4", ".flac", ".pdf")


def config(seed: str = SEEDS[0], **overrides: object):
    raw = {
        "seed": seed,
        "created": "2026-11-28",
        "language": "en",
        "title": "",
        "domain": "edge.example.invalid",
        "reserved": [XHTTP_PATH],
    }
    raw.update(overrides)
    return SITE.parse_config(raw)


@functools.lru_cache(maxsize=64)
def _built(seed: str, overrides: str) -> dict:
    return SITE.build_site(config(seed, **json.loads(overrides)))


def built(seed: str = SEEDS[0], **overrides: object) -> dict:
    """Собранный сайт; одинаковые настройки собираются один раз за прогон."""
    return _built(seed, json.dumps(overrides, sort_keys=True))


def pages(site: dict) -> dict:
    return {name: data.decode("utf-8") for name, (data, _) in site.items() if name.endswith(".html")}


class Links(HTMLParser):
    """Локальные ссылки страницы, баланс её тегов, поля форм и заголовки."""

    VOID = {"meta", "link", "img", "br", "hr", "input", "source", "wbr", "track"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.targets: list[str] = []
        self.stack: list[str] = []
        self.problems: list[str] = []
        self.in_form = 0
        self.field_names: list[str] = []
        self.form_actions: list[str] = []
        self.headings: list[int] = []
        self.infos: list[str] = []
        self.ids: list[str] = []
        self.uses: list[str] = []

    def handle_starttag(self, tag: str, attributes: list) -> None:
        values = dict(attributes)
        for name, value in attributes:
            if name in ("href", "src", "poster") and value:
                self.targets.append(value)
        if tag == "use":
            self.uses.append(values.get("href", ""))
        if "id" in values:
            self.ids.append(values["id"])
        if "data-info" in values:
            self.infos.append(values["data-info"])
        if tag == "form":
            self.in_form += 1
            self.form_actions.append(values.get("action", ""))
        if tag in ("input", "textarea", "select") and self.in_form and "name" in values:
            self.field_names.append(f"{tag}:{values.get('name')}")
        if re.fullmatch(r"h[1-6]", tag):
            self.headings.append(int(tag[1]))
        if tag not in self.VOID:
            self.stack.append(tag)

    def handle_endtag(self, tag: str) -> None:
        if tag == "form" and self.in_form:
            self.in_form -= 1
        if not self.stack or self.stack.pop() != tag:
            self.problems.append(f"лишний или непарный закрывающий тег {tag}")


def page_links(data: bytes | str) -> Links:
    parser = Links()
    parser.feed(data.decode("utf-8") if isinstance(data, bytes) else data)
    parser.close()
    return parser


def target_file(target: str) -> str:
    """Файл, который Nginx отдаст по локальному адресу."""
    path = target.split("#", 1)[0].split("?", 1)[0].lstrip("/")
    if path == "" or path.endswith("/"):
        return path + "index.html"
    return path


def meta(page: str, attribute: str, name: str) -> str | None:
    found = re.search(rf'<meta {attribute}="{re.escape(name)}" content="([^"]*)">', page)
    return found.group(1) if found else None


# --- разбор файлов медиатеки -------------------------------------------------


class Bits:
    """Чтение потока битов старшим битом вперёд (строка из '0' и '1')."""

    def __init__(self, data: bytes) -> None:
        self.text = "".join(format(byte, "08b") for byte in data)
        self.pos = 0

    def u(self, width: int) -> int:
        if width == 0:
            return 0
        value = int(self.text[self.pos:self.pos + width], 2)
        self.pos += width
        return value

    def ue(self) -> int:
        one = self.text.index("1", self.pos)
        zeros = one - self.pos
        self.pos = one + 1
        return (1 << zeros) - 1 + self.u(zeros)

    def se(self) -> int:
        value = self.ue()
        return (value + 1) // 2 if value & 1 else -(value // 2)

    def align(self) -> None:
        self.pos = (self.pos + 7) // 8 * 8

    def raw(self, count: int) -> bytes:
        assert self.pos % 8 == 0
        value = int(self.text[self.pos:self.pos + 8 * count], 2).to_bytes(count, "big")
        self.pos += 8 * count
        return value

    def more_rbsp_data(self) -> bool:
        return self.pos < self.text.rindex("1")


def mp4_boxes(data: bytes, start: int = 0, end: int | None = None) -> list[tuple[bytes, int, int]]:
    """Коробки MP4 уровня: (тип, начало тела, конец)."""
    end = len(data) if end is None else end
    boxes, offset = [], start
    while offset < end:
        size, kind = struct.unpack(">I4s", data[offset:offset + 8])
        assert size >= 8, kind
        boxes.append((kind, offset + 8, offset + size))
        offset += size
    assert offset == end
    return boxes


def mp4_find(data: bytes, path: list[bytes]) -> tuple[int, int]:
    start, end = 0, len(data)
    containers = {b"moov", b"trak", b"mdia", b"minf", b"stbl", b"dinf"}
    for kind in path:
        for found, body, stop in mp4_boxes(data, start, end):
            if found == kind:
                start, end = body, stop
                break
        else:
            raise AssertionError(f"нет коробки {kind!r}")
        assert kind in containers or kind == path[-1]
    return start, end


def mp4_samples(data: bytes) -> tuple[bytes, list[bytes], dict]:
    """avcC, кадры (NAL без длины) и сведения о ролике."""
    start, _ = mp4_find(data, [b"moov", b"mvhd"])
    timescale, duration = struct.unpack(">II", data[start + 12:start + 20])
    start, _ = mp4_find(data, [b"moov", b"trak", b"tkhd"])
    width, height = struct.unpack(">II", data[start + 76:start + 84])
    stsd, _ = mp4_find(data, [b"moov", b"trak", b"mdia", b"minf", b"stbl", b"stsd"])
    avc1 = stsd + 8
    assert data[avc1 + 4:avc1 + 8] == b"avc1"
    avcc_size = struct.unpack(">I", data[avc1 + 86:avc1 + 90])[0]
    assert data[avc1 + 90:avc1 + 94] == b"avcC"
    avcc = data[avc1 + 94:avc1 + 86 + avcc_size]
    stsz, _ = mp4_find(data, [b"moov", b"trak", b"mdia", b"minf", b"stbl", b"stsz"])
    count = struct.unpack(">I", data[stsz + 8:stsz + 12])[0]
    sizes = struct.unpack(f">{count}I", data[stsz + 12:stsz + 12 + 4 * count])
    stco, _ = mp4_find(data, [b"moov", b"trak", b"mdia", b"minf", b"stbl", b"stco"])
    offset = struct.unpack(">I", data[stco + 8:stco + 12])[0]
    mdat = next(body for kind, body, _ in mp4_boxes(data) if kind == b"mdat")
    assert offset == mdat
    samples = []
    for size in sizes:
        length = struct.unpack(">I", data[offset:offset + 4])[0]
        assert length == size - 4
        samples.append(data[offset + 4:offset + size])
        offset += size
    assert offset == len(data)
    stts, _ = mp4_find(data, [b"moov", b"trak", b"mdia", b"minf", b"stbl", b"stts"])
    entries, frames, delta = struct.unpack(">III", data[stts + 4:stts + 16])
    mdhd, _ = mp4_find(data, [b"moov", b"trak", b"mdia", b"mdhd"])
    track_scale = struct.unpack(">I", data[mdhd + 12:mdhd + 16])[0]
    facts = {"seconds": duration / timescale, "width": width >> 16, "height": height >> 16,
             "frames": frames, "fps": track_scale / delta, "count": count}
    return avcc, samples, facts


def unescape(nal: bytes) -> bytes:
    out, zeros = bytearray(), 0
    for byte in nal:
        if zeros >= 2 and byte == 3:
            zeros = 0
            continue
        out.append(byte)
        zeros = zeros + 1 if byte == 0 else 0
    return bytes(out)


class MiniH264:
    """Декодер ровно того подмножества H.264 Baseline, которое пишет сборщик:
    I_PCM, Intra16x16 без остатка, P_Skip и P_L0_16x16 с целым вектором без
    остатка; деблокинг выключен. Всё прочее - ошибка теста."""

    def __init__(self, avcc: bytes) -> None:
        assert avcc[:4] == bytes((1, 66, 0xC0, 30)), avcc[:4].hex()
        length = struct.unpack(">H", avcc[6:8])[0]
        sps = Bits(unescape(avcc[8:8 + length]))
        assert sps.u(8) == 0x67
        assert (sps.u(8), sps.u(8), sps.u(8)) == (66, 0xC0, 30)
        assert sps.ue() == 0
        self.frame_bits = sps.ue() + 4
        assert sps.ue() == 2          # pic_order_cnt_type
        assert sps.ue() == 1          # max_num_ref_frames
        sps.u(1)
        self.mbw, self.mbh = sps.ue() + 1, sps.ue() + 1
        assert sps.u(1) == 1
        sps.u(1)
        crop = [0, 0, 0, 0]
        if sps.u(1):
            crop = [sps.ue() for _ in range(4)]
        self.width = self.mbw * 16 - 2 * (crop[0] + crop[1])
        self.height = self.mbh * 16 - 2 * (crop[2] + crop[3])
        self.planes = None

    def neighbour_counts(self, pcm: set, mx: int, my: int) -> int:
        counts = [16 if key in pcm else 0 for key, ok in (((mx - 1, my), mx > 0), ((mx, my - 1), my > 0)) if ok]
        return (counts[0] + counts[1] + 1) >> 1 if len(counts) == 2 else (counts[0] if counts else 0)

    def intra(self, bits: Bits, planes: list, pcm: set, mx: int, my: int, mb_type: int) -> None:
        if mb_type == 25:
            bits.align()
            for index, size in ((0, 16), (1, 8), (2, 8)):
                width = self.mbw * size
                block = bits.raw(size * size)
                for row in range(size):
                    start = (my * size + row) * width + mx * size
                    planes[index][start:start + size] = block[row * size:(row + 1) * size]
            pcm.add((mx, my))
            return
        assert 1 <= mb_type <= 4, mb_type   # Intra16x16 с cbp = 0
        luma_mode = mb_type - 1
        chroma_mode = bits.ue()
        assert bits.se() == 0
        n = self.neighbour_counts(pcm, mx, my)
        if n < 2:
            assert bits.u(1) == 1
        else:
            assert n >= 8 and bits.u(6) == 3
        for index, size, mode in ((0, 16, luma_mode), (1, 8, chroma_mode), (2, 8, chroma_mode)):
            width = self.mbw * size
            plane = planes[index]
            x, y = mx * size, my * size
            top = bytes(plane[(y - 1) * width + x:(y - 1) * width + x + size]) if y else None
            left = bytes(plane[(y + row) * width + x - 1] for row in range(size)) if x else None
            rows = [bytearray(size) for _ in range(size)]
            if index == 0 and mode == 0 or index > 0 and mode == 2:
                rows = [bytearray(top) for _ in range(size)]
            elif mode == 1:
                rows = [bytearray((left[row],)) * size for row in range(size)]
            elif index == 0:
                assert mode == 2
                if top is not None and left is not None:
                    dc = (sum(top) + sum(left) + 16) >> 5
                elif top is not None or left is not None:
                    dc = (sum(top or left) + 8) >> 4
                else:
                    dc = 128
                rows = [bytearray((dc,)) * 16 for _ in range(16)]
            else:
                assert mode == 0
                for xo, yo in ((0, 0), (4, 0), (0, 4), (4, 4)):
                    above = sum(top[xo:xo + 4]) if top is not None else None
                    beside = sum(left[yo:yo + 4]) if left is not None else None
                    # 8.3.4.1-3: угловые блоки берут оба края, верхний правый
                    # предпочитает верх, нижний левый - левый край.
                    if (xo, yo) in ((0, 0), (4, 4)) and above is not None and beside is not None:
                        dc = (above + beside + 4) >> 3
                    else:
                        order = (beside, above) if (xo, yo) in ((0, 0), (4, 4), (0, 4)) else (above, beside)
                        chosen = next((value for value in order if value is not None), None)
                        dc = 128 if chosen is None else (chosen + 2) >> 2
                    for row in range(yo, yo + 4):
                        rows[row][xo:xo + 4] = bytes((dc,)) * 4
            for row in range(size):
                plane[(y + row) * width + x:(y + row) * width + x + size] = rows[row]

    @staticmethod
    def median(values: list[int]) -> int:
        return sorted(values)[1]

    def predict(self, motion: dict, mx: int, my: int) -> tuple[int, int]:
        def take(x: int, y: int):
            if x < 0 or y < 0 or x >= self.mbw:
                return None
            vector = motion[(x, y)]
            return (-1, (0, 0)) if vector is None else (0, vector)

        a, b, c = take(mx - 1, my), take(mx, my - 1), take(mx + 1, my - 1)
        if c is None:
            c = take(mx - 1, my - 1)
        if b is None and c is None and a is not None:
            b = c = a
        a, b, c = (n if n is not None else (-1, (0, 0)) for n in (a, b, c))
        matching = [n for n in (a, b, c) if n[0] == 0]
        if len(matching) == 1:
            return matching[0][1]
        return self.median([a[1][0], b[1][0], c[1][0]]), self.median([a[1][1], b[1][1], c[1][1]])

    def copy(self, planes: list, reference: list, mx: int, my: int, vector: tuple[int, int]) -> None:
        assert vector[0] % 8 == 0 and vector[1] % 8 == 0, vector   # целые точки и в цветности
        for index, size, scale in ((0, 16, 4), (1, 8, 8), (2, 8, 8)):
            width, height = self.mbw * size, self.mbh * size
            dx, dy = vector[0] // scale, vector[1] // scale
            for row in range(size):
                y = min(max(my * size + row + dy, 0), height - 1)
                start = (my * size + row) * width + mx * size
                planes[index][start:start + size] = bytes(
                    reference[index][y * width + min(max(mx * size + column + dx, 0), width - 1)]
                    for column in range(size)
                )

    def decode(self, samples: list[bytes]):
        reference = None
        for number, sample in enumerate(samples):
            kind, importance = sample[0] & 31, sample[0] >> 5
            assert (kind, importance) == ((5, 3) if number == 0 else (1, 2)), (number, kind)
            bits = Bits(unescape(sample[1:]))
            assert bits.ue() == 0
            slice_type = bits.ue()
            assert slice_type == (7 if number == 0 else 5)
            assert bits.ue() == 0
            assert bits.u(self.frame_bits) == number % (1 << self.frame_bits)
            if number == 0:
                assert bits.ue() == 0
                assert bits.u(2) == 0
            else:
                assert bits.u(3) == 0
            assert bits.se() == 0
            assert bits.ue() == 1
            if reference is None:
                planes = [bytearray(self.mbw * 16 * self.mbh * 16), bytearray(self.mbw * 8 * self.mbh * 8),
                          bytearray(self.mbw * 8 * self.mbh * 8)]
            else:
                planes = [bytearray(plane) for plane in reference]
            pcm: set = set()
            motion: dict = {}
            address, total = 0, self.mbw * self.mbh
            while address < total:
                if number:
                    run = bits.ue()
                    for _ in range(run):
                        mx, my = address % self.mbw, address // self.mbw
                        vector = (0, 0)
                        if mx and my:
                            left, up = motion[(mx - 1, my)], motion[(mx, my - 1)]
                            if left != (0, 0) and up != (0, 0):
                                vector = self.predict(motion, mx, my)
                        if vector != (0, 0):
                            self.copy(planes, reference, mx, my, vector)
                        motion[(mx, my)] = vector
                        address += 1
                    if address >= total:
                        break
                mx, my = address % self.mbw, address // self.mbw
                mb_type = bits.ue()
                if number and mb_type == 0:
                    guess = self.predict(motion, mx, my)
                    vector = (guess[0] + bits.se(), guess[1] + bits.se())
                    assert bits.ue() == 0
                    self.copy(planes, reference, mx, my, vector)
                    motion[(mx, my)] = vector
                else:
                    self.intra(bits, planes, pcm, mx, my, mb_type - (5 if number else 0))
                    motion[(mx, my)] = None
                address += 1
            assert not bits.more_rbsp_data(), number
            reference = planes
            yield planes


def flac_decode(data: bytes) -> tuple[list[int], dict]:
    """Декодер FLAC (моно, 16 бит): проверяет CRC каждого кадра и MD5 потока."""
    assert data[:4] == b"fLaC" and data[4] == 0x80
    length = int.from_bytes(data[5:8], "big")
    info = Bits(data[8:8 + length])
    info.u(16)
    info.u(16)
    info.u(24)
    info.u(24)
    rate, channels, depth, total = info.u(20), info.u(3) + 1, info.u(5) + 1, info.u(36)
    md5 = data[8 + 18:8 + 34]
    assert (channels, depth) == (1, 16)
    samples: list[int] = []
    position = 8 + length
    while position < len(data):
        bits = Bits(data[position:position + 65536])
        assert bits.u(14) == 0x3FFE and bits.u(2) == 0
        code, rate_code, assignment, size_code = bits.u(4), bits.u(4), bits.u(4), bits.u(3)
        assert bits.u(1) == 0 and assignment == 0 and size_code == 0b100
        lead = bits.u(8)
        extra = 0 if lead < 0x80 else (2 if lead >> 5 == 0b110 else 3 if lead >> 4 == 0b1110 else 4) - 1
        bits.u(8 * extra)
        block = 4096 if code == 0b1100 else bits.u(16) + 1
        assert code in (0b1100, 0b0111)
        header = bits.pos // 8
        assert SITE.crc8(data[position:position + header]) == bits.u(8)
        assert bits.u(1) == 0
        kind = bits.u(6)
        assert bits.u(1) == 0

        def signed(width: int) -> int:
            value = bits.u(width)
            return value - (1 << width) if value >> (width - 1) else value

        if kind == 0:
            values = [signed(16)] * block
        else:
            if 8 <= kind <= 12:
                order, coefs, shift = kind - 8, None, 0
            else:
                assert kind >= 32, kind
                order = kind - 31
            warm = [signed(16) for _ in range(order)]
            if kind >= 32:
                precision = bits.u(4) + 1
                shift = signed(5)
                coefs = [signed(precision) for _ in range(order)]
            assert bits.u(2) == 0
            partition = bits.u(4)
            residual = []
            for index in range(1 << partition):
                parameter = bits.u(4)
                assert parameter < 15
                count = (block >> partition) - (order if index == 0 else 0)
                for _ in range(count):
                    one = bits.text.index("1", bits.pos)
                    quotient = one - bits.pos
                    bits.pos = one + 1
                    folded = (quotient << parameter) | bits.u(parameter)
                    residual.append(folded >> 1 if folded % 2 == 0 else -(folded >> 1) - 1)
            values = warm
            fixed = {0: (), 1: (1,), 2: (2, -1), 3: (3, -3, 1), 4: (4, -6, 4, -1)}
            for value in residual:
                if coefs is None:
                    guess = sum(weight * values[-1 - lag] for lag, weight in enumerate(fixed[order]))
                else:
                    guess = sum(coef * values[-1 - lag] for lag, coef in enumerate(coefs)) >> shift
                values.append(value + guess)
        bits.align()
        end = bits.pos // 8
        assert SITE.crc16(data[position:position + end]) == bits.u(16)
        samples += values
        position += end + 2
    assert len(samples) == total
    assert hashlib.md5(struct.pack(f"<{len(samples)}h", *samples)).digest() == md5
    return samples, {"rate": rate, "seconds": total / rate}


def pdf_pages(data: bytes) -> int:
    """Число страниц PDF после проверки таблицы смещений и длины потоков."""
    assert data.startswith(b"%PDF-1.4\n") and data.endswith(b"%%EOF\n")
    table = int(re.search(rb"startxref\n(\d+)\n%%EOF\n$", data).group(1))
    assert data[table:table + 5] == b"xref\n"
    head = re.match(rb"xref\n0 (\d+)\n", data[table:])
    count = int(head.group(1))
    rows = data[table + head.end():table + head.end() + 20 * count]
    for number in range(1, count):
        offset = int(rows[20 * number:20 * number + 10])
        assert data[offset:].startswith(b"%d 0 obj\n" % number), number
    streams = re.findall(rb"<< /Length (\d+) >>\nstream\n(.*?)\nendstream", data, re.DOTALL)
    assert streams
    for length, stream in streams:
        assert int(length) == len(stream)
        assert b" Tf" in stream or b" re" in stream
    pages = re.findall(rb"/Type /Page ", data)
    total = int(re.search(rb"/Type /Pages /Kids \[[^\]]*\] /Count (\d+)", data).group(1))
    assert total == len(pages)
    return total


def svg_size(data: bytes) -> tuple[int, int]:
    root = ElementTree.fromstring(data)
    return int(root.attrib["width"]), int(root.attrib["height"])


def info_facts(raw: str) -> tuple[dict, dict]:
    document = json.loads(raw)
    return document, {index: value for index, value in document["x"]}


class GeneratorTests(unittest.TestCase):
    def test_same_settings_give_the_same_site(self) -> None:
        # Кэш роликов и звуков очищается: иначе вторая сборка взяла бы их из
        # первой, и сравнение ничего бы не доказывало.
        SITE._MEDIA_CACHE.clear()
        first = SITE.build_site(config())
        SITE._MEDIA_CACHE.clear()
        self.assertEqual(first, SITE.build_site(config()))

    def test_every_installation_gets_its_own_site(self) -> None:
        sites = [built(seed) for seed in SEEDS]
        for pattern in (r"\.css$", r"\.js$", r"/(icons|sprite|symbols|glyphs)\.[0-9a-f]{8}\.svg$"):
            contents = [next(data for name, (data, _) in site.items() if re.search(pattern, name)) for site in sites]
            self.assertEqual(len(set(contents)), len(sites), pattern)
        self.assertEqual(len({site["index.html"][0] for site in sites}), len(sites))
        # Набор адресов тоже не общий: одинаковая карта страниц у всех установок
        # была бы приметой не хуже одинакового текста.
        self.assertGreater(len({tuple(sorted(site)) for site in sites}), len(sites) // 2)
        # Ни один файл медиатеки (рисунок, ролик, звук) не повторяется между установками.
        media = [data for site in sites for name, (data, _) in site.items()
                 if name.endswith((".svg", ".mp4", ".flac")) and "/" in name]
        self.assertEqual(len(set(media)), len(media))
        # Картинка для соцсетей тоже своя у каждой установки.
        social = [data for site in sites for name, (data, _) in site.items() if name.endswith(".png") and "/" in name]
        self.assertEqual(len(social), len(sites))
        self.assertEqual(len(set(social)), len(sites))

    def test_every_local_link_leads_to_a_file(self) -> None:
        for seed in SEEDS:
            for language in ("ru", "en"):
                site = built(seed, language=language)
                for name, text in pages(site).items():
                    parsed = page_links(text)
                    self.assertEqual(parsed.problems, [], name)
                    self.assertEqual(parsed.stack, [], name)
                    for target in parsed.targets:
                        # mailto:/tel: и внутренние якоря - не адреса файлов.
                        if target.startswith(("mailto:", "tel:", "#")):
                            continue
                        if target.startswith("https://"):
                            self.assertTrue(target.startswith("https://edge.example.invalid/"), target)
                            target = target[len("https://edge.example.invalid"):]
                        self.assertTrue(target.startswith("/"), f"{name}: {target}")
                        self.assertIn(target_file(target), site, f"{name}: {target}")
                    for raw in parsed.infos:
                        document, _ = info_facts(raw)
                        for key in ("s", "h", "p"):
                            self.assertIn(target_file(document[key]), site, f"{name}: {document[key]}")

    def test_xml_files_are_well_formed(self) -> None:
        for seed in SEEDS[:4]:
            for name, (data, _) in built(seed).items():
                if name.endswith(".svg"):
                    try:
                        ElementTree.fromstring(data)
                    except ElementTree.ParseError as error:
                        self.fail(f"{name}: {error}")

    def test_site_is_closed_to_indexing(self) -> None:
        # Поисковикам сайт закрыт дважды: метка на каждой странице и X-Robots-Tag
        # от Nginx на каждом ответе (его проверяют тесты конфигурации). robots.txt
        # обход не запрещает: иначе поисковик не увидел бы noindex. Карты сайта и
        # ленты, которые приглашали бы обходчик, нет.
        for seed in SEEDS[:3]:
            site = built(seed)
            self.assertEqual(site["robots.txt"][0], b"User-agent: *\nDisallow:\n")
            self.assertFalse([name for name in site if name.endswith((".xml", "sitemap.xml"))])
            for name, text in pages(site).items():
                self.assertEqual(meta(text, "name", "robots"), "noindex, nofollow", name)
                self.assertNotIn('rel="canonical"', text, name)

    def test_site_is_complete_and_moderate_in_size(self) -> None:
        for seed in SEEDS:
            site = built(seed)
            for required in SITE.FIXED_FILES:
                self.assertIn(required, site)
            names = list(site)
            self.assertGreaterEqual(sum(1 for name in names if name.endswith(".html")), 35)
            for extension, low, high in ((".mp4", 3, 3), (".flac", 3, 3), (".pdf", 3, 3), (".txt", 3, 3)):
                count = sum(1 for name in names if name.endswith(extension))
                self.assertTrue(low <= count <= high, (seed, extension, count))
            self.assertLess(max(len(data) for name, (data, _) in site.items() if name.endswith(".mp4")), 160_000)
            self.assertLess(max(len(data) for name, (data, _) in site.items() if name.endswith(".svg")), 60_000)
            # Весь сайт - меньше 2 МБ даже на русском, где каждая буква - два байта.
            for language in ("en", "ru"):
                self.assertLess(sum(len(data) for data, _ in built(seed, language=language).values()), 2_000_000)
            # Каталог без index.html Nginx отдал бы как 403; у страниц его нет.
            for name in names:
                if name.endswith(".html"):
                    self.assertTrue(name.endswith(("index.html", ".html")))

    def test_nothing_in_the_site_names_the_cascade(self) -> None:
        words = re.compile(rb"kalimera|vless|xray|xhttp|vpn|proxy|wireguard|amnezia|tunnel", re.IGNORECASE)
        for seed in SEEDS[:5]:
            for language in ("ru", "en"):
                for name, (data, _) in built(seed, language=language).items():
                    self.assertIsNone(words.search(name.encode()), name)
                    # Байты роликов, звуков и картинок тоже: в них такое слово
                    # изредка складывается случайно, и сборщик пересобирает файл.
                    self.assertIsNone(words.search(data), name)
                    if name.endswith(BINARY):
                        continue
                    self.assertNotIn(XHTTP_PATH.encode(), data, name)
                    self.assertNotIn(seed.encode(), data, name)
                    self.assertNotIn(seed[:8].encode(), data, name)

    def test_site_never_takes_addresses_under_the_xhttp_path(self) -> None:
        # Nginx отдаёт Xray всё, что начинается с пути XHTTP, в том числе адреса,
        # у которых путь - только начало имени каталога.
        for reserved in ("/w", "/works", "/s", "/a", "/p", "/img", "/assets/app", "/series/tiles", "/app/library"):
            for seed in SEEDS:
                try:
                    site = built(seed, reserved=[reserved])
                except SITE.SiteError:
                    # Обязательные адреса (/apple-touch-icon.png и т. п.)
                    # переименовать нельзя: сборщик обязан отказаться, а не
                    # собрать сайт без них.
                    self.assertTrue(
                        any(("/" + name).startswith(reserved) for name in SITE.FIXED_FILES), reserved
                    )
                    continue
                for name in site:
                    self.assertFalse(("/" + name).startswith(reserved), f"{reserved}: {name}")

    def test_xhttp_path_over_a_required_address_is_refused(self) -> None:
        for reserved in ("/index", "/favicon", "/robots.txt", "/4"):
            with self.assertRaises(SITE.SiteError):
                built(reserved=[reserved])

    def test_dates_lie_before_the_day_the_site_was_enabled(self) -> None:
        created = time.mktime(time.strptime("2026-11-28", "%Y-%m-%d"))
        for seed in SEEDS:
            site = built(seed)
            moments = [moment for _, moment in site.values()]
            self.assertLess(max(moments), created)
            self.assertGreater(max(moments), created - 20 * 86400)
            self.assertGreater(min(moments), created - 480 * 86400)
            # Страницы и файлы датированы по-разному, а не одной минутой сборки.
            self.assertGreater(len(set(moments)), 15)

    def test_icons_are_real_images(self) -> None:
        site = built()
        png = site["apple-touch-icon.png"][0]
        self.assertEqual(png[:8], b"\x89PNG\r\n\x1a\n")
        width, height, depth, kind = struct.unpack(">IIBB", png[16:26])
        self.assertEqual((width, height, depth, kind), (180, 180, 8, 6))
        length = struct.unpack(">I", png[33:37])[0]
        self.assertEqual(png[37:41], b"IDAT")
        self.assertEqual(len(zlib.decompress(png[41:41 + length])), 180 * (1 + 4 * 180))
        ico = site["favicon.ico"][0]
        reserved, kind, count = struct.unpack("<HHH", ico[:6])
        self.assertEqual((reserved, kind, count), (0, 1, 1))
        size, offset = struct.unpack("<II", ico[14:22])
        self.assertEqual(ico[offset:offset + 8], b"\x89PNG\r\n\x1a\n")
        self.assertEqual(len(ico), offset + size)

    def test_social_card_is_a_real_image_on_every_page(self) -> None:
        for seed in SEEDS[:3]:
            site = built(seed)
            for name, text in pages(site).items():
                image = meta(text, "property", "og:image")
                self.assertEqual(image, meta(text, "name", "twitter:image"), name)
                path = image[len("https://edge.example.invalid/"):]
                png = site[path][0]
                self.assertEqual(png[:8], b"\x89PNG\r\n\x1a\n")
                self.assertEqual(struct.unpack(">IIBB", png[16:26]), (1200, 630, 8, 2))
                self.assertEqual(meta(text, "property", "og:image:width"), "1200", name)
                self.assertEqual(meta(text, "property", "og:image:height"), "630", name)
            length = struct.unpack(">I", png[33:37])[0]
            self.assertEqual(len(zlib.decompress(png[41:41 + length])), 630 * (1 + 3 * 1200))

    def test_title_from_settings_is_used_and_escaped(self) -> None:
        site = built(title='Линии & <углы> "45"')
        page = site["index.html"][0].decode("utf-8")
        self.assertIn("Линии &amp; &lt;углы&gt; &quot;45&quot;", page)
        self.assertNotIn("<углы>", page)
        script = next(data for name, (data, _) in site.items() if name.endswith(".js"))
        self.assertEqual(script.count(b"*/"), 1)

    def test_languages(self) -> None:
        russian = built(language="ru")["index.html"][0].decode("utf-8")
        self.assertIn('<html lang="ru">', russian)
        self.assertIsNotNone(re.search("[А-Яа-я]", russian))
        # Английский - язык по умолчанию: без настройки language сайт английский,
        # и ни на одной его странице нет кириллицы.
        raw = {"seed": SEEDS[0], "created": "2026-11-28", "title": "", "domain": "edge.example.invalid",
               "reserved": [XHTTP_PATH]}
        self.assertEqual(SITE.parse_config(raw).language, "en")
        for seed in SEEDS[:4]:
            for name, (data, _) in built(seed, language="en").items():
                if name.endswith((".html", ".css", ".js", ".svg", ".txt")):
                    text = data.decode("utf-8")
                    self.assertIsNone(re.search("[А-Яа-яЁё]", text), name)
                    if name.endswith(".html"):
                        self.assertIn('<html lang="en">', text, name)

    def test_palettes_meet_wcag_aa(self) -> None:
        # Палитра выбирается из подобранного набора, и в каждой текст читается:
        # контраст всех пар «текст на фоне» не ниже 4.5 (уровень AA).
        self.assertGreaterEqual(len(SITE.PALETTES), 10)
        self.assertEqual(len({entry[0] for entry in SITE.PALETTES}), len(SITE.PALETTES))
        for key, primary, accent in SITE.PALETTES:
            tokens = SITE.palette_tokens(primary, accent)
            pairs = {
                "ink/bg": (tokens["ink"], tokens["bg"]),
                "ink/tint": (tokens["ink"], tokens["tint"]),
                "muted/bg": (tokens["muted"], tokens["bg"]),
                "muted/tint": (tokens["muted"], tokens["tint"]),
                "muted/white": (tokens["muted"], "#ffffff"),
                "primary/bg": (tokens["primary"], tokens["bg"]),
                "primary/tint": (tokens["primary"], tokens["tint"]),
                "on_primary/primary": (tokens["on_primary"], tokens["primary"]),
                "on_primary/primary_strong": (tokens["on_primary"], tokens["primary_strong"]),
                "on_accent/accent": (tokens["on_accent"], tokens["accent"]),
                "on_accent/accent_strong": (tokens["on_accent"], tokens["accent_strong"]),
                "accent_ink/bg": (tokens["accent_ink"], tokens["bg"]),
                "accent_ink/tint": (tokens["accent_ink"], tokens["tint"]),
                "deep_soft/deep": (tokens["deep_soft"], tokens["deep"]),
                "white/deep": ("#ffffff", tokens["deep"]),
            }
            for name, (text, background) in pairs.items():
                self.assertGreaterEqual(SITE.contrast(text, background), 4.5, f"{key}: {name}")
        self.assertAlmostEqual(SITE.contrast("#000000", "#ffffff"), 21.0, places=6)
        self.assertAlmostEqual(SITE.contrast("#777777", "#777777"), 1.0, places=6)

    def test_every_motif_renders_in_every_mood(self) -> None:
        # Снимки медиатеки - слоистые пейзажи: у каждого сюжета небо с градиентом
        # и не меньше десятка фигур, каждый рисуется в каждом своём настроении.
        self.assertGreaterEqual(len(SITE.MOTIF_MOODS), 10)
        self.assertEqual(set(SITE.PHOTO_TITLES), set(SITE.MOTIF_MOODS))
        for motif, moods in SITE.MOTIF_MOODS.items():
            for mood in moods:
                self.assertIn(mood, SITE.MOOD_WORDS)
                for hero, (width, height) in ((False, (1600, 1000)), (True, (2400, 1200))):
                    body = SITE.scene(SITE.Rng("ab" * 16, motif, mood, hero), motif, mood, width, height, hero)
                    text = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}">'
                            + "".join(body) + "</svg>")
                    try:
                        root = ElementTree.fromstring(text)
                    except ElementTree.ParseError as error:
                        self.fail(f"{motif}/{mood}: {error}")
                    shapes = [node for node in root.iter() if node.tag.split("}")[-1] in
                              ("path", "rect", "circle", "ellipse")]
                    self.assertGreaterEqual(len(shapes), 10, f"{motif}/{mood}")
                    self.assertIn('id="sky"', text, f"{motif}/{mood}")
                    self.assertNotIn("style=", text, f"{motif}/{mood}")
                    self.assertLess(len(text), 40_000, f"{motif}/{mood}")

    def test_pages_fit_a_strict_content_security_policy(self) -> None:
        # CSP сайта не разрешает ни inline-стили, ни inline-обработчики, ни
        # сторонние источники: значит, их и не должно быть в разметке.
        handler = re.compile(r"<[^>]+\son[a-z]+\s*=", re.IGNORECASE)
        for seed in SEEDS[:4]:
            for language in ("en", "ru"):
                for name, (data, _) in built(seed, language=language).items():
                    if name.endswith(BINARY):
                        continue
                    text = data.decode("utf-8")
                    if name.endswith((".html", ".svg")):
                        self.assertNotIn(" style=", text, name)
                        self.assertIsNone(handler.search(text), name)
                        self.assertNotIn("javascript:", text, name)
                    if name.endswith(".html"):
                        self.assertNotIn("<style", text, name)
                        self.assertNotIn("<iframe", text, name)
                        for attributes in re.findall(r"<script\b([^>]*)>", text):
                            self.assertTrue(
                                "src=" in attributes or 'type="application/ld+json"' in attributes
                                or 'type="application/json"' in attributes, name)
                    if name.endswith(".css"):
                        self.assertNotIn("@import", text, name)
                        for target in re.findall(r"url\(([^)]+)\)", text):
                            self.assertTrue(target.strip('"').startswith("data:image/svg+xml"), target)
                    if name.endswith(".js"):
                        self.assertNotIn("eval(", text, name)
                        self.assertNotIn("new Function", text, name)
                        self.assertNotIn("://", text, name)

    def test_home_shows_the_product(self) -> None:
        for seed in SEEDS[:5]:
            site = built(seed)
            home = site["index.html"][0].decode("utf-8")
            parsed = page_links(home)
            self.assertEqual(parsed.headings.count(1), 1)
            # Первый экран - окно продукта из настоящих миниатюр медиатеки.
            mock_block = home[home.index('<div class="mock" aria-hidden="true">'):home.index('<div class="formats">')]
            thumbs = re.findall(r'<img src="(/[^"]+)"', mock_block)
            self.assertGreaterEqual(len(thumbs), 6)
            for thumb in thumbs:
                self.assertIn(thumb.lstrip("/"), site)
            # Все внутренние якоря ведут на существующие разделы.
            for anchor in re.findall(r'href="/?#([a-z-]+)"', home):
                self.assertIn(anchor, parsed.ids, anchor)
            for section in ("features", "how", "plans"):
                self.assertIn(section, parsed.ids)
            style = next(data for name, (data, _) in site.items() if name.endswith(".css")).decode()
            self.assertIn("prefers-reduced-motion", style)
            self.assertIn("position: sticky", style)
            for width in ("1180px", "1024px", "960px", "720px", "420px"):
                self.assertIn(f"@media (max-width: {width})", style)

    def test_emblem_is_shared_by_header_and_icons(self) -> None:
        for seed in SEEDS[:5]:
            site = built(seed)
            skin = SITE.pick_skin(config(seed))
            icon = site["favicon.svg"][0].decode("utf-8")
            ElementTree.fromstring(icon)
            page = site["index.html"][0].decode("utf-8")
            shapes = SITE.emblem_shapes(skin.emblem, "#ffffff", skin.values["accent"])
            self.assertIn(shapes, icon)
            self.assertIn(shapes, page)
            self.assertIn(skin.values["primary"], icon)
        for motif in SITE.EMBLEMS:
            # Знак занимает заметную, но не всю площадь значка, и в PNG он тот же.
            marks = sum(
                1 for row in range(40) for column in range(40)
                if SITE.emblem_class(motif, (column + 0.5) / 40, (row + 0.5) / 40)
            )
            self.assertTrue(80 <= marks <= 900, (motif, marks))

    def test_library_is_planned_sensibly(self) -> None:
        for seed in SEEDS:
            site = SITE.Site(config(seed))
            kinds = [item.kind for item in site.items]
            self.assertTrue(9 <= kinds.count("photo") <= 11, seed)
            self.assertEqual((kinds.count("video"), kinds.count("audio"), kinds.count("doc")), (3, 3, 5))
            self.assertEqual(len({item.key for item in site.items}), len(site.items))
            self.assertEqual(len({item.name for item in site.items}), len(site.items))
            self.assertTrue(3 <= sum(item.starred for item in site.items) <= 4)
            self.assertTrue(1 <= len(site.collections) <= 4)
            for collection in site.collections:
                self.assertTrue(collection.items)
                self.assertEqual(collection.moment, max(item.moment for item in collection.items))
                for item in collection.items:
                    self.assertIs(item.collection, collection)
            # Владельцы - «вы» или участники с именем и инициалом, без фамилий.
            for item in site.items:
                self.assertTrue(item.owner == "you" or re.fullmatch(r"\w+ \w\.", item.owner), item.owner)

    def test_forms_and_script_transmit_nothing(self) -> None:
        # Формы - только видимость: поля без name, формы без action и метода,
        # сценарий без единого сетевого вызова и без записи в хранилище. Сама
        # «загрузка» строится сценарием и тоже без name.
        for seed in SEEDS[:5]:
            for language in ("ru", "en"):
                site = built(seed, language=language)
                for name, text in pages(site).items():
                    parsed = page_links(text)
                    self.assertEqual(parsed.field_names, [], f"{name}: {parsed.field_names}")
                    for action in parsed.form_actions:
                        self.assertEqual(action, "", f"{name}: action={action!r}")
                    self.assertNotIn("method=", text, name)
                    self.assertNotIn(' name="', re.sub(r'<meta [^>]*>', "", text), name)
                password = next(text for text in pages(site).values() if 'type="password"' in text)
                self.assertNotIn('name="password"', password)
                script = next(d for n, (d, _) in site.items() if n.endswith(".js")).decode()
                for forbidden in ("fetch", "XMLHttpRequest", "sendBeacon", "WebSocket", "EventSource",
                                  "localStorage", "sessionStorage", "indexedDB", "document.cookie", "new Image",
                                  "navigator.send", "FormData", "postMessage", "serviceWorker", ".submit("):
                    self.assertNotIn(forbidden, script, forbidden)
                self.assertIn('type="file"', script)
                self.assertIn("createObjectURL", script)
                self.assertIn("revokeObjectURL", script)

    def test_forms_say_honestly_that_nothing_is_sent(self) -> None:
        # После проверки полей форма не говорит «отправлено» и не обещает ответ:
        # она ничего не отправляет, а форма связи предлагает написать на почту.
        for language in ("ru", "en"):
            site = built(language=language)
            done = [value.replace("&#x27;", "'").replace("&#39;", "'") for text in pages(site).values()
                    for value in re.findall(r'data-done="([^"]*)"', text)]
            self.assertTrue(done, language)
            for value in done:
                self.assertNotRegex(value.lower(), r"has been sent|was sent|we'll reply|отправлено|мы ответим", value)
            self.assertTrue(any("@edge.example.invalid" in value for value in done), language)

    def test_contacts_are_fictional(self) -> None:
        # Английские номера - из блоков Ofcom для кино и ТВ. У российских номеров
        # такого блока нет, поэтому в русской версии нет ни телефона, ни улицы.
        for seed in SEEDS[:6]:
            english = built(seed, language="en")
            for name, text in pages(english).items():
                for number in re.findall(r'href="tel:([^"]*)"', text):
                    self.assertRegex(number, r"^\+44(207946|161496|131496|117496|113496|141496|121496)0\d{3}$", name)
            self.assertIn('href="tel:+44', english["index.html"][0].decode())
            russian = built(seed, language="ru")
            for name, text in pages(russian).items():
                self.assertNotIn("tel:", text, name)
                self.assertNotRegex(text, r"\+7[ (]|\b8[ -]800\b", name)
                self.assertNotIn("ул. ", text, name)

    def test_structured_data(self) -> None:
        def blocks(text: str) -> list:
            found = re.findall(r'<script type="application/ld\+json">(.*?)</script>', text, re.DOTALL)
            return [json.loads(piece.replace("\\u003c", "<")) for piece in found]

        for seed in SEEDS[:3]:
            types = set()
            for name, text in pages(built(seed)).items():
                for block in blocks(text):
                    types.add(block.get("@type"))
                    if block["@type"] == "FAQPage":
                        self.assertGreaterEqual(len(block["mainEntity"]), 10)
            self.assertEqual(types, {"WebSite", "Organization", "FAQPage"}, seed)

    def test_pages_carry_complete_metadata(self) -> None:
        for seed in SEEDS[:3]:
            for language in ("en", "ru"):
                site = built(seed, language=language)
                titles, descriptions = {}, {}
                for name, text in pages(site).items():
                    self.assertTrue(text.startswith("<!doctype html>\n"), name)
                    self.assertIn(f'<html lang="{language}">', text, name)
                    self.assertIn('<meta charset="utf-8">', text, name)
                    self.assertIn('<meta name="viewport" content="width=device-width, initial-scale=1">', text, name)
                    title = re.search(r"<title>([^<]+)</title>", text).group(1)
                    description = meta(text, "name", "description")
                    self.assertTrue(description and len(description) > 20, name)
                    for prop in ("og:title", "og:description", "og:url", "og:image", "og:image:alt", "og:site_name",
                                 "og:type", "og:locale"):
                        self.assertTrue(meta(text, "property", prop), f"{name}: {prop}")
                    for key in ("twitter:card", "twitter:title", "twitter:description", "twitter:image"):
                        self.assertTrue(meta(text, "name", key), f"{name}: {key}")
                    self.assertEqual(meta(text, "name", "twitter:card"), "summary_large_image")
                    for icon in ('rel="icon" href="/favicon.ico"', 'rel="icon" href="/favicon.svg"',
                                 'rel="apple-touch-icon"'):
                        self.assertIn(icon, text, name)
                    titles.setdefault(title, []).append(name)
                    descriptions.setdefault(description, []).append(name)
                    # Ровно один h1, и уровни заголовков не перескакивают.
                    levels = page_links(text).headings
                    self.assertEqual(levels[0], 1, name)
                    self.assertEqual(levels.count(1), 1, name)
                    for before, after in zip(levels, levels[1:]):
                        self.assertLessEqual(after, before + 1, f"{name}: {levels}")
                self.assertEqual([names for names in titles.values() if len(names) > 1], [], (seed, language))
                self.assertEqual([names for names in descriptions.values() if len(names) > 1], [],
                                 (seed, language))

    def test_icon_sprite_has_every_symbol(self) -> None:
        for seed in SEEDS[:3]:
            site = built(seed)
            sprite_name = next(name for name in site if re.search(r"\.[0-9a-f]{8}\.svg$", name))
            root = ElementTree.fromstring(site[sprite_name][0])
            symbols = {node.attrib["id"] for node in root if node.tag.endswith("symbol")}
            self.assertEqual(symbols, set(SITE.ICONS))
            for name, text in pages(site).items():
                for use in page_links(text).uses:
                    path, _, symbol = use.partition("#")
                    self.assertEqual(path.lstrip("/"), sprite_name, name)
                    self.assertIn(symbol, symbols, name)
            script = next(d for n, (d, _) in site.items() if n.endswith(".js")).decode()
            for symbol in re.findall(r'icon\("([a-z]+)"\)', script):
                self.assertIn(symbol, symbols, symbol)

    def test_script_finds_every_string_it_uses(self) -> None:
        for language in ("en", "ru"):
            site = built(language=language)
            script = next(d for n, (d, _) in site.items() if n.endswith(".js")).decode()
            used = set(re.findall(r"\bT\.([a-z_]+)", script))
            page = next(text for text in pages(site).values() if 'id="ui-text"' in text)
            raw = re.search(r'<script type="application/json" id="ui-text">(.*?)</script>', page, re.DOTALL).group(1)
            strings = json.loads(raw)
            self.assertEqual(used - set(strings), set(), language)
            for kind in SITE.KINDS:
                self.assertIn(f"type_{kind}_one", strings)
            self.assertEqual(len(strings["labels"]), len(SITE.Site.FACT_KEYS))
            # Каждая страница рабочей панели несёт строки интерфейса, страницы сайта - нет.
            for name, text in pages(site).items():
                self.assertEqual('id="ui-text"' in text, 'class="in-app"' in text, name)

    def test_cards_describe_the_real_files(self) -> None:
        # Всё, что карточка и страница файла говорят о файле, правда: размер в
        # байтах, разрешение, длительность, число страниц и строк, формат.
        for seed in SEEDS[:3]:
            site = built(seed)
            library = SITE.Site(config(seed))
            library_page = pages(site)[library.urls.file(library.library_url())]
            infos = page_links(library_page).infos
            self.assertEqual(len(infos), len(library.items))
            labels = {key: index for index, key in enumerate(SITE.Site.FACT_KEYS)}
            for raw in infos:
                document, facts = info_facts(raw)
                data = site[document["s"].lstrip("/")][0]
                self.assertTrue(document["n"].lower().endswith("." + document["f"].lower()))
                size = int(re.search(r"\(([\d,]+) bytes\)", facts[labels["meta_size"]]).group(1).replace(",", ""))
                self.assertEqual(size, len(data), document["n"])
                if document["k"] == "photo":
                    self.assertEqual(facts[labels["meta_dimensions"]], "{} × {}".format(*svg_size(data)))
                elif document["k"] == "video":
                    _, _, video = mp4_samples(data)
                    self.assertEqual(facts[labels["meta_dimensions"]], f"{video['width']} × {video['height']}")
                    self.assertEqual(facts[labels["meta_duration"]], f"{video['seconds']:.1f} s")
                    self.assertEqual(facts[labels["meta_frames"]], str(round(video["fps"])))
                elif document["k"] == "audio":
                    _, sound = flac_decode(data)
                    self.assertEqual(facts[labels["meta_duration"]], f"{sound['seconds']:.1f} s")
                    self.assertEqual(facts[labels["meta_rate"]], f"{sound['rate'] // 1000} kHz")
                elif document["f"] == "PDF":
                    self.assertEqual(facts[labels["meta_pages"]], str(pdf_pages(data)))
                    self.assertEqual(data[:5], b"%PDF-")
                else:
                    text = data.decode("utf-8")
                    self.assertEqual(facts[labels["meta_lines"]], str(len(text.splitlines())))

    def test_video_decodes_to_the_drawn_frames(self) -> None:
        # Собственный декодер того подмножества H.264, что пишет сборщик, даёт
        # ровно те кадры, что нарисованы (сжатие без потерь). То же самое видит
        # браузер: ролики проверены декодированием в Chromium (WebCodecs).
        site_object = SITE.Site(config())
        site_object.render_media()
        for item in [item for item in site_object.items if item.kind == "video"]:
            avcc, samples, facts = mp4_samples(item.data)
            self.assertEqual((facts["width"], facts["height"]), (640, 360))
            self.assertEqual((facts["frames"], facts["count"]), (144, 144))
            self.assertEqual(facts["seconds"], 6.0)
            self.assertEqual(facts["fps"], 24)
            clip = item.clip
            self.assertIsNotNone(clip)
            decoder = MiniH264(avcc)
            self.assertEqual((decoder.width, decoder.height), (640, 360))
            frames = list(decoder.decode(samples))
            drawn = list(SITE.clip_frames(clip))
            self.assertEqual(len(frames), len(drawn))
            for index, (decoded, original) in enumerate(zip(frames, drawn)):
                self.assertEqual([bytes(plane) for plane in decoded], [bytes(plane) for plane in original.planes],
                                 f"{item.source}: кадр {index}")
            # Ролик действительно движется: последний кадр не равен первому.
            self.assertNotEqual(bytes(frames[0][0]), bytes(frames[-1][0]))

    def test_clip_lanes_hold_uniform_rows(self) -> None:
        # Фигуры едут по полосам из строк одного цвета: иначе за фигурой
        # оставался бы видимый прямоугольник, а сдвиг не предсказывался бы.
        for key, builder in SITE.CLIP_BUILDERS.items():
            for seed in SEEDS[:6]:
                clip = builder(SITE.Rng(seed, "clip", key))
                ground = SITE.Canvas(clip.width, 368)
                SITE.paint(ground, clip.background)
                lanes = []
                for sprite in clip.sprites:
                    top, bottom = sprite.lane
                    self.assertEqual((top % 16, bottom % 16), (0, 0), key)
                    for other in lanes:
                        self.assertTrue(bottom <= other[0] or top >= other[1], key)
                    lanes.append(sprite.lane)
                    xs = [sprite.at(frame) for frame in range(clip.frames)]
                    self.assertTrue(all(x % 2 == 0 for x in xs))
                    left, right = max(0, min(xs)), min(clip.width, max(xs) + sprite.width)
                    for index, (width, _, scale) in enumerate(ground.sizes):
                        plane = ground.planes[index]
                        for row in range(top // scale, bottom // scale):
                            line = plane[row * width + left // scale:row * width + right // scale]
                            self.assertEqual(len(set(line)), 1, f"{key}/{seed}: строка {row}")

    def test_sounds_decode_to_the_synthesised_samples(self) -> None:
        for seed in SEEDS[:2]:
            site_object = SITE.Site(config(seed))
            site_object.render_media()
            for item in [item for item in site_object.items if item.kind == "audio"]:
                samples, facts = flac_decode(item.data)
                self.assertEqual(facts["rate"], 16000)
                self.assertEqual(samples, item.samples)
                self.assertTrue(samples == SITE.sound(item.source, SITE.Rng(seed, "sound", item.source), 16000) or
                                any(samples == SITE.sound(item.source, SITE.Rng(seed, "sound", item.source, attempt), 16000)
                                    for attempt in range(1, 16)))
                self.assertGreater(max(abs(value) for value in samples), 10_000)
                # FLAC сжимает звук хотя бы в полтора раза против WAV.
                self.assertLess(len(item.data), len(samples) * 2 / 1.5)

    def test_documents_are_well_formed(self) -> None:
        for seed in SEEDS[:3]:
            site_object = SITE.Site(config(seed))
            site_object.render_media()
            for item in [item for item in site_object.items if item.kind == "doc"]:
                if item.fmt == "PDF":
                    self.assertEqual(pdf_pages(item.data), item.pages)
                    self.assertEqual(svg_size(item.thumb), (595, 842))
                else:
                    text = item.data.decode("utf-8")
                    self.assertTrue(text.endswith("\n"))
                    self.assertEqual(len(text.splitlines()), item.lines)

    def test_platform_independent_math(self) -> None:
        # Свои синус и экспонента дают те же значения, что math, до ошибок
        # последних знаков, но собраны только из операций с точным округлением.
        for step in range(-200, 200):
            value = step * 0.173
            self.assertAlmostEqual(SITE.dsin(value), math.sin(value), places=9)
            self.assertAlmostEqual(SITE.dcos(value), math.cos(value), places=9)
        for value in (-10.0, -1.0, -0.001, 0.0, 0.5, 3.0):
            self.assertAlmostEqual(SITE.dexp(value) / math.exp(value), 1.0, places=9)

    def test_settings_are_validated(self) -> None:
        for broken in (
            {"seed": "short"},
            {"seed": "Z" * 32},
            {"created": "28.11.2026"},
            {"language": "de"},
            {"title": "x" * 61},
            {"title": "строка\nвторая"},
            {"domain": "bad domain"},
            {"reserved": ["no-slash"]},
            {"reserved": "/path"},
        ):
            with self.assertRaises(SITE.SiteError, msg=str(broken)):
                config(**broken)

    def test_output_is_pinned_to_the_generator_revision(self) -> None:
        # Сайт уже установленного FRONT пересобирается только при смене настроек
        # или номера GENERATOR_REVISION. Правка сборщика, которая меняет его
        # вывод без смены номера, дала бы после замены FRONT другой сайт под
        # тем же доменом. Изменили вывод намеренно - увеличьте номер и обновите
        # хеши. PNG и ICO не учитываются: их сжатые байты зависят от сборки
        # zlib (поэтому адрес картинки для соцсетей хешируется не по байтам, а
        # потоки PDF не сжимаются).
        # Номер 4 - сайт платформы хранения медиафайлов: хеши сняты на Linux
        # (glibc), Python 3.12.
        expected = {
            "en": "6a6cddee0f7b14862eed5b63d10fcc773f55a2f220b004bd3a987ed15af8e1a5",
            "ru": "9a4121d74908f81dbc83e03273176f7f280f592047d927559d224a309fc99a31",
        }
        self.assertEqual(SITE.GENERATOR_REVISION, 4)
        for language, pinned in expected.items():
            site = built("00112233445566778899aabbccddeeff", language=language)
            digest = hashlib.sha256()
            for name in sorted(site):
                if name.endswith((".png", ".ico")):
                    continue
                data, moment = site[name]
                digest.update(f"{name}\0{moment}\0".encode() + hashlib.sha256(data).digest())
            self.assertEqual(digest.hexdigest(), pinned, language)

    def test_random_stream_is_fixed(self) -> None:
        # Алгоритм потока менять нельзя: от него зависит каждый уже собранный
        # сайт. Значения получены от этой же реализации splitmix64.
        stream = SITE.Rng("0" * 32, "check")
        first = [stream.next() for _ in range(3)]
        again = SITE.Rng("0" * 32, "check")
        self.assertEqual(first, [again.next() for _ in range(3)])
        self.assertNotEqual(first, [SITE.Rng("0" * 32, "other").next() for _ in range(3)])
        self.assertTrue(all(0 <= value < 2 ** 64 for value in first))
        # Сами значения тоже закреплены: проверка «поток повторяется» прошла бы
        # и после замены алгоритма.
        self.assertEqual(first, [9853748854655708442, 8830725205050021769, 9111102554585781078])
        self.assertEqual(SITE.Rng("1" * 32, "spread").uniform(2, 5), 2.20832094619654)
        self.assertEqual(SITE.Rng("ab" * 16, "x").randint(1, 1000), 266)
        self.assertEqual(SITE.Rng("ab" * 16, "x").below(7), 3)


class BuildOnDiskTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        base = Path(self.directory.name)
        self.root = base / "www" / "site"
        self.state = base / "state"
        (base / "www").mkdir()
        self.config = config()

    def test_build_is_idempotent_and_keeps_dates(self) -> None:
        self.assertTrue(SITE.build(self.config, self.root, self.state))
        before = {path: path.stat().st_mtime_ns for path in self.root.rglob("*") if path.is_file()}
        self.assertFalse(SITE.build(self.config, self.root, self.state))
        after = {path: path.stat().st_mtime_ns for path in self.root.rglob("*") if path.is_file()}
        self.assertEqual(before, after)
        expected = built()
        self.assertEqual({path.relative_to(self.root).as_posix() for path in before}, set(expected))
        for name, (data, moment) in expected.items():
            path = self.root / name
            self.assertEqual(path.read_bytes(), data)
            self.assertEqual(int(path.stat().st_mtime), moment)
            if os.name != "nt":
                self.assertEqual(path.stat().st_mode & 0o777, 0o644)
        self.assertFalse(self.root.with_name("site.new").exists())
        self.assertFalse(self.root.with_name("site.old").exists())

    def test_damage_is_seen_and_repaired(self) -> None:
        SITE.build(self.config, self.root, self.state)
        manifest = SITE.read_manifest(self.state)
        self.assertEqual(SITE.tree_problems(self.root, manifest), [])
        (self.root / "index.html").write_text("взлом", encoding="utf-8")
        (self.root / "robots.txt").unlink()
        (self.root / "extra.php").write_text("<?php", encoding="utf-8")
        problems = SITE.tree_problems(self.root, manifest)
        self.assertEqual(
            sorted(problems),
            ["изменён файл index.html", "лишний файл extra.php", "нет файла robots.txt"],
        )
        self.assertTrue(SITE.build(self.config, self.root, self.state))
        self.assertEqual(SITE.tree_problems(self.root, SITE.read_manifest(self.state)), [])
        self.assertFalse((self.root / "extra.php").exists())

    def test_changed_settings_rebuild_the_site(self) -> None:
        SITE.build(self.config, self.root, self.state)
        self.assertTrue(SITE.build(config(title="Другое название"), self.root, self.state))
        self.assertIn("Другое название", (self.root / "index.html").read_text(encoding="utf-8"))

    def test_command_line(self) -> None:
        settings = Path(self.directory.name) / "config.json"
        settings.write_text(
            json.dumps({"seed": SEEDS[1], "created": "2026-11-28", "language": "en", "title": "",
                        "domain": "edge.example.invalid", "reserved": [XHTTP_PATH]}),
            encoding="utf-8",
        )
        common = ["--root", str(self.root), "--state", str(self.state)]

        def run(*arguments: str) -> subprocess.CompletedProcess:
            return subprocess.run(
                [sys.executable, str(GENERATOR_PATH), *arguments],
                capture_output=True, text=True, encoding="utf-8", check=False,
            )

        self.assertEqual(run("verify", *common).returncode, 1)
        first = run("build", "--config", str(settings), *common)
        self.assertEqual((first.returncode, first.stdout.strip()), (0, "changed"), first.stderr)
        self.assertEqual(run("build", "--config", str(settings), *common).stdout.strip(), "unchanged")
        self.assertEqual(run("verify", "--config", str(settings), *common).returncode, 0)
        (self.root / "index.html").write_text("x", encoding="utf-8")
        damaged = run("verify", "--config", str(settings), *common)
        self.assertEqual(damaged.returncode, 1)
        self.assertIn("изменён файл index.html", damaged.stderr)
        settings.write_text(settings.read_text(encoding="utf-8").replace('"en"', '"de"'), encoding="utf-8")
        refused = run("build", "--config", str(settings), *common)
        self.assertEqual(refused.returncode, 2)
        self.assertIn("language", refused.stderr)
        self.assertEqual(run("remove", *common).returncode, 0)
        self.assertFalse(self.root.exists())
        self.assertFalse(self.state.exists())


class InstallerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.production = Path(self.directory.name)
        self.front = self.production / "group_vars" / "front.yml"
        self.front.parent.mkdir(parents=True)

    def write(self, **values: object) -> None:
        self.front.write_text(yaml.safe_dump(values, allow_unicode=True), encoding="utf-8")

    def read(self) -> dict:
        return yaml.safe_load(self.front.read_text(encoding="utf-8"))

    def answers(self, *lines: str):
        return mock.patch("builtins.input", side_effect=list(lines))

    def test_new_settings_pass_role_and_generator_validation(self) -> None:
        tasks = FRONT_TASKS.read_text(encoding="utf-8")
        seed_pattern = re.search(r"front_site_seed is match\('([^']+)'\)", tasks).group(1)
        date_pattern = re.search(r"front_site_created \| string is match\('([^']+)'\)", tasks).group(1)
        seeds = set()
        for _ in range(50):
            values = DEPLOY.new_front_site("en", "Lines")
            self.assertEqual(set(values), set(DEPLOY.FRONT_SITE_KEYS))
            self.assertRegex(values["front_site_seed"], seed_pattern)
            self.assertRegex(values["front_site_created"], date_pattern)
            seeds.add(values["front_site_seed"])
            SITE.parse_config({
                "seed": values["front_site_seed"], "created": values["front_site_created"],
                "language": values["front_site_language"], "title": values["front_site_title"],
                "domain": "edge.example.invalid", "reserved": [XHTTP_PATH],
            })
        self.assertEqual(len(seeds), 50)

    def test_enable_writes_settings_and_keeps_the_rest(self) -> None:
        self.write(front_enabled=True, front_xhttp_path="/kept", front_origin_domain="o.example.invalid")
        with self.answers("", "Малые формы"), mock.patch("builtins.print"):
            self.assertTrue(DEPLOY.enable_front_site(self.production))
        values = self.read()
        self.assertEqual(values["front_xhttp_path"], "/kept")
        self.assertIs(values["front_site_enabled"], True)
        # Пустой ответ на вопрос о языке - английский: он задан по умолчанию.
        self.assertEqual(values["front_site_language"], "en")
        self.assertEqual(values["front_site_title"], "Малые формы")
        self.assertRegex(values["front_site_seed"], r"^[0-9a-f]{32}$")
        # Дата читается из YAML строкой, а не объектом даты.
        self.assertIsInstance(values["front_site_created"], str)
        with mock.patch("builtins.print") as printed:
            self.assertFalse(DEPLOY.enable_front_site(self.production))
        self.assertIn("уже включён", printed.call_args[0][0])

    def test_enabled_russian_site_can_be_switched_to_english(self) -> None:
        self.write(front_enabled=True)
        with self.answers("ru", ""), mock.patch("builtins.print"):
            DEPLOY.enable_front_site(self.production)
        before = self.read()
        self.assertEqual(before["front_site_language"], "ru")
        # Отказ ничего не меняет.
        with self.answers("n"), mock.patch("builtins.print") as printed:
            self.assertFalse(DEPLOY.enable_front_site(self.production))
        self.assertIn("уже включён", printed.call_args[0][0])
        self.assertEqual(self.read(), before)
        # Согласие меняет только язык: зерно, название и день включения прежние,
        # то есть сайт остаётся тем же, но на английском.
        with self.answers(""), mock.patch("builtins.print"):
            self.assertTrue(DEPLOY.enable_front_site(self.production))
        after = self.read()
        self.assertEqual(after, {**before, "front_site_language": "en"})
        with mock.patch("builtins.print") as printed:
            self.assertFalse(DEPLOY.enable_front_site(self.production))
        self.assertIn("уже включён", printed.call_args[0][0])

    def test_disable_keeps_the_seed_and_enable_can_return_the_same_site(self) -> None:
        self.write(front_enabled=True)
        with self.answers("en", ""), mock.patch("builtins.print"):
            DEPLOY.enable_front_site(self.production)
        first = self.read()
        with mock.patch("builtins.print"):
            self.assertTrue(DEPLOY.disable_front_site(self.production))
            self.assertFalse(DEPLOY.disable_front_site(self.production))
        disabled = self.read()
        self.assertNotIn("front_site_enabled", disabled)
        self.assertEqual(disabled["front_site_seed"], first["front_site_seed"])
        with self.answers(""), mock.patch("builtins.print"):
            DEPLOY.enable_front_site(self.production)
        self.assertEqual(self.read(), first)
        with mock.patch("builtins.print"):
            DEPLOY.disable_front_site(self.production)
        with self.answers("n", "ru", ""), mock.patch("builtins.print"):
            DEPLOY.enable_front_site(self.production)
        self.assertNotEqual(self.read()["front_site_seed"], first["front_site_seed"])

    def test_enable_needs_a_front(self) -> None:
        with self.assertRaises(SystemExit) as raised:
            DEPLOY.enable_front_site(self.production / "missing")
        self.assertIn("FRONT", str(raised.exception))
        self.write(front_enabled=False)
        with self.assertRaises(SystemExit):
            DEPLOY.enable_front_site(self.production)

    def test_bad_answers_are_refused(self) -> None:
        self.write(front_enabled=True)
        with self.answers("de"), mock.patch("builtins.print"), self.assertRaises(SystemExit):
            DEPLOY.enable_front_site(self.production)
        with self.answers("ru", "x" * 61), mock.patch("builtins.print"), self.assertRaises(SystemExit):
            DEPLOY.enable_front_site(self.production)
        self.assertNotIn("front_site_seed", self.read())

    def test_flags_are_wired(self) -> None:
        source = DEPLOY_PATH.read_text(encoding="utf-8")
        gateway = GATEWAY.read_text(encoding="utf-8")
        for flag in ("--enable-front-site", "--disable-front-site"):
            self.assertIn(f'("{flag}", args.{flag[2:].replace("-", "_")}),', source)
            self.assertIn(f"'--resume {flag}'|", gateway)
            self.assertIn(f"{flag},", gateway)
        self.assertIn("**front_site,", source)


def render(template: Path, **variables: object) -> str:
    environment = jinja2.Environment(
        trim_blocks=True, undefined=jinja2.StrictUndefined, keep_trailing_newline=True
    )
    environment.filters["quote"] = lambda value: shlex.quote(str(value))
    environment.filters["bool"] = lambda value: str(value).lower() in ("true", "yes", "1")
    environment.filters["b64encode"] = lambda value: base64.b64encode(str(value).encode("utf-8")).decode("ascii")
    return environment.from_string(template.read_text(encoding="utf-8")).render(**variables)


def nginx_config(site: bool, **overrides: object) -> str:
    values = {
        "front_cert_present": True,
        "front_xhttp_listen_port": 8080,
        "front_origin_domain": "origin.example.invalid",
        "front_origin_cert_path": "/etc/letsencrypt/live/origin.example.invalid/fullchain.pem",
        "front_origin_key_path": "/etc/letsencrypt/live/origin.example.invalid/privkey.pem",
        "front_xhttp_path": XHTTP_PATH,
    }
    if site:
        values.update(front_site_active=True, front_site_root="/var/www/kalimera-site")
    values.update(overrides)
    return render(NGINX_TEMPLATE, **values)



class NginxTemplateTests(unittest.TestCase):
    def test_without_the_site_the_configuration_is_unchanged(self) -> None:
        # Существующие каскады получают прежний файл байт в байт: и без
        # переменной вовсе, и с явным false. Хеши сняты с шаблона до появления
        # сайта (коммит 28db9cc) при тех же значениях: полный файл и заготовка
        # для получения сертификата. Хеш полного файла пересчитан после аудита
        # 2026-12-10: в блоках upstream и server 443 добавлена строка
        # keepalive_requests, а в пояснении к location - новый размер пакета
        # аплинка; затем в блок server 443 добавлена large_client_header_buffers
        # под пакет в четырёх заголовках. Сайта это не касается.
        current = nginx_config(False)
        self.assertEqual(current, nginx_config(False, front_site_active=False))
        self.assertEqual(current, nginx_config(False, front_site_active="False"))
        self.assertIn("    location / {\n        return 404;\n    }\n}\n", current)
        self.assertNotIn("front_site", current)
        self.assertNotIn("root ", current.replace("root /var/www/html;", ""))
        self.assertEqual(
            hashlib.sha256(current.encode("utf-8")).hexdigest(),
            "da11a87ba47600408282765fd0addec90bbe676f42d30f153e5d03e611a5704d",
        )
        for site in (False, True):
            stage = nginx_config(site, front_cert_present=False)
            self.assertEqual(
                hashlib.sha256(stage.encode("utf-8")).hexdigest(),
                "036c32a0f3d6e6dedde7249cc28c728fa603a867017b10f61a7369249059105b",
            )

    def test_acme_stage_has_no_site(self) -> None:
        text = nginx_config(True, front_cert_present=False)
        self.assertNotIn("front_site_expires", text)
        self.assertNotIn("kalimera-site", text)
        self.assertIn("return 404;", text)

    def test_site_is_served_without_regex_locations(self) -> None:
        text = nginx_config(True)
        self.assertIn("    root /var/www/kalimera-site;\n", text)
        self.assertIn("        try_files $uri $uri/ =404;\n", text)
        self.assertIn("    error_page 404 /404.html;\n", text)
        self.assertNotIn("return 404;", text)
        # Регулярные location nginx проверяет раньше обычных: появись такой,
        # он мог бы перехватить запросы пути XHTTP.
        self.assertIsNone(re.search(r"location\s+~", text))
        locations = re.findall(r"^\s*location\s+(.+?)\s*\{", text, re.MULTILINE)
        self.assertEqual(
            locations, ["/.well-known/acme-challenge/", "/", XHTTP_PATH, "= /404.html", "/"]
        )
        # Путь XHTTP настроен как прежде.
        start = text.index(f"location {XHTTP_PATH} {{")
        block = text[start:text.index("\n    }\n", start)]
        without = nginx_config(False)
        start = without.index(f"location {XHTTP_PATH} {{")
        self.assertEqual(block, without[start:without.index("\n    }\n", start)])

    def test_site_carries_security_headers(self) -> None:
        text = nginx_config(True)
        # CSP, X-Frame-Options, X-Robots-Tag и Permissions-Policy - и для
        # страниц, и для 404 (add_header между location не наследуется).
        self.assertEqual(text.count("add_header Content-Security-Policy"), 2)
        self.assertEqual(text.count("add_header X-Frame-Options DENY always;"), 2)
        self.assertEqual(text.count('add_header X-Robots-Tag "noindex, nofollow" always;'), 2)
        self.assertEqual(text.count("add_header Permissions-Policy"), 2)
        # Только HTTPS: браузер запоминает это на год; другие имена домена и
        # список preload не затрагиваются.
        self.assertEqual(re.findall(r"add_header Strict-Transport-Security (.+);", text),
                         ['"max-age=31536000" always'] * 2)
        policies = set(re.findall(r'add_header Content-Security-Policy "([^"]+)" always;', text))
        self.assertEqual(len(policies), 1)
        directives = dict(part.strip().split(" ", 1) for part in policies.pop().split(";"))
        self.assertEqual(directives, {
            "default-src": "'self'", "img-src": "'self' data: blob:", "media-src": "'self' blob:",
            "style-src": "'self'", "script-src": "'self'", "font-src": "'self'",
            # Ни запросов из сценария, ни отправки форм страница сделать не может.
            "connect-src": "'none'", "form-action": "'none'",
            "object-src": "'none'", "base-uri": "'self'", "frame-ancestors": "'none'",
        })
        self.assertNotIn("unsafe-inline", text)
        self.assertNotIn("unsafe-eval", text)
        # Без сайта этих заголовков нет (хеш незатронутой конфигурации закреплён
        # отдельным тестом), и к пути XHTTP они не относятся.
        bare = nginx_config(False)
        for header in ("Content-Security-Policy", "X-Frame-Options", "Permissions-Policy", "X-Robots-Tag",
                       "Strict-Transport-Security"):
            self.assertNotIn(header, bare)
        # Блок server на порту 80 только перенаправляет на HTTPS: заголовка HSTS
        # в нём нет (по HTTP браузер его всё равно не принимает).
        plain_block = text[:text.index("listen 443")]
        self.assertNotIn("Strict-Transport-Security", plain_block)
        self.assertIn("return 301 https://$host$request_uri;", plain_block)

    def test_site_location_names_every_file_type_of_the_site(self) -> None:
        text = nginx_config(True)
        block = re.search(r"        types \{\n(.*?)\n        \}\n", text, re.DOTALL).group(1)
        table = {}
        for line in block.splitlines():
            kind, *extensions = line.split()
            for extension in extensions:
                table[extension.rstrip(";")] = kind
        self.assertEqual(table["flac"], "audio/flac")
        self.assertEqual(table["mp4"], "video/mp4")
        self.assertEqual(table["pdf"], "application/pdf")
        # Таблица заменяет стандартную целиком, поэтому в ней каждый тип файлов
        # сайта - иначе Nginx отдал бы его как application/octet-stream.
        site = built()
        self.assertEqual({Path(name).suffix.lstrip(".") for name in site} - set(table), set())


class WiringTests(unittest.TestCase):
    def test_role_defaults_keep_the_site_off(self) -> None:
        defaults = yaml.safe_load(FRONT_DEFAULTS.read_text(encoding="utf-8"))
        self.assertIs(defaults["front_site_enabled"], False)
        self.assertEqual(defaults["front_site_seed"], "")
        # Язык по умолчанию - английский и в роли, и в установщике.
        self.assertEqual(defaults["front_site_language"], "en")
        self.assertEqual(DEPLOY.new_front_site()["front_site_language"], "en")
        # Домен сайта - домен CDN, когда сайт отдаётся через CDN, иначе домен
        # прямого подключения (поведение проверяет test_audit_bugfixes).
        self.assertIn("front_cdn_domain", defaults["front_site_domain"])
        self.assertIn("else front_client_domain }}", defaults["front_site_domain"])
        self.assertNotEqual(defaults["front_site_root"], "/var/www/html")

    def test_role_builds_before_nginx_and_removes_after_it(self) -> None:
        tasks = yaml.safe_load(FRONT_TASKS.read_text(encoding="utf-8"))
        names = [task["name"] for task in tasks]
        build = names.index("Сборка: сайт FRONT")
        nginx = names.index("Установка: полная конфигурация Nginx (с TLS-блоком)")
        applied = names.index("Применение: конфигурация FRONT-релея")
        removal = names.index("Удаление: сайт FRONT при отключении")
        self.assertLess(names.index("Проверка: каталоги сайта FRONT"), build)
        self.assertLess(build, nginx)
        self.assertLess(nginx, applied)
        self.assertLess(applied, removal)
        # Пути удаляемых каталогов проверяются и при выключенном сайте.
        self.assertNotIn("when", tasks[names.index("Проверка: каталоги сайта FRONT")])
        self.assertEqual(tasks[removal]["when"], "not (front_site_active | bool)")
        settings = tasks[names.index("Установка: настройки сайта FRONT")]
        self.assertEqual(settings["vars"]["front_site_settings"]["reserved"], ["{{ front_xhttp_path }}"])
        self.assertEqual(settings["ansible.builtin.copy"]["mode"], "0600")

    def test_role_path_patterns_accept_defaults_and_refuse_dangerous_values(self) -> None:
        defaults = yaml.safe_load(FRONT_DEFAULTS.read_text(encoding="utf-8"))
        tasks = FRONT_TASKS.read_text(encoding="utf-8")
        for key, dangerous in (
            ("front_site_root", ("/", "/var/www", "/var/www/a/b", "/etc", "/var/www/..")),
            ("front_site_state_dir", ("/", "/var/lib", "/var/lib/dpkg", "/var/lib/kalimera-x/..")),
            ("front_site_config_path", ("/etc/passwd", "/etc/nginx/nginx.conf", "/etc/kalimera-x")),
            ("front_site_command_path", ("/usr/local/libexec", "/usr/bin/python3")),
        ):
            pattern = re.search(rf"{key} is match\('([^']+)'\)", tasks).group(1)
            self.assertRegex(defaults[key], pattern)
            for value in dangerous:
                self.assertIsNone(re.match(pattern, value), f"{key}: {value}")

    def test_health_checks_exist_only_with_the_site(self) -> None:
        text = AWG_HEALTH.read_text(encoding="utf-8")
        self.assertEqual(text.count("{% if front_site_enabled | default(false) | bool %}"), 2)
        self.assertIn("check_minor 'сайт FRONT собран и не изменён' front_site_is_intact", text)
        self.assertIn("check 'Nginx отдаёт главную страницу сайта FRONT' front_site_is_served", text)
        # Проба идёт на локальный Nginx: от DNS, CDN и сети результат не зависит.
        self.assertIn("--resolve {{ (front_origin_domain ~ ':443:127.0.0.1') | quote }}", text)

    def test_self_heal_knows_both_checks(self) -> None:
        text = SELF_HEAL.read_text(encoding="utf-8")
        self.assertIn("'Nginx отдаёт главную страницу сайта FRONT')\n            plan_action=nginx ;;", text)
        self.assertIn("'сайт FRONT собран и не изменён')\n            plan_action=front_site ;;", text)
        self.assertIn("front_site) echo 'пересборка сайта FRONT' ;;", text)
        self.assertRegex(text, r"front_backend xray vless_sync front_site nginx certbot")
        self.assertIn("front_site)\n", text)

    def test_integrity_and_cascade_check(self) -> None:
        integrity = INTEGRITY.read_text(encoding="utf-8")
        self.assertIn("{{ front_site_command_path | default('/usr/local/libexec/kalimera-front-site') }}", integrity)
        self.assertIn("{{ front_site_config_path | default('/etc/kalimera-front-site/config.json') }}", integrity)
        cascade = CASCADE.read_text(encoding="utf-8")
        self.assertIn("emit_row CDN OK 'сайт FRONT через CDN' 'главная страница отдаётся'", cascade)
        self.assertIn("emit_row CDN WARN 'сайт FRONT через CDN'", cascade)


class AnsibleExpressionTests(unittest.TestCase):
    """Выражения роли вычисляет настоящий шаблонизатор Ansible."""

    @classmethod
    def setUpClass(cls) -> None:
        try:
            from ansible.parsing.dataloader import DataLoader
            from ansible.template import Templar
        except ImportError as error:
            raise unittest.SkipTest(f"нужен ansible-core: {error}") from error
        try:
            from ansible.template import trust_as_template
        except ImportError:
            def trust_as_template(value):
                return value
        cls.trust = staticmethod(trust_as_template)
        cls.templar_class, cls.loader_class = Templar, DataLoader
        cls.defaults = yaml.safe_load(FRONT_DEFAULTS.read_text(encoding="utf-8"))
        cls.tasks = {task["name"]: task for task in yaml.safe_load(FRONT_TASKS.read_text(encoding="utf-8"))}

    def trusted(self, value):
        if isinstance(value, str):
            return self.trust(value)
        if isinstance(value, dict):
            return {key: self.trusted(item) for key, item in value.items()}
        if isinstance(value, list):
            return [self.trusted(item) for item in value]
        return value

    def evaluate(self, expression: str, **variables: object):
        names = {key: self.trusted(value) for key, value in self.defaults.items() if key.startswith("front_")}
        names.update({key: self.trusted(value) for key, value in variables.items()})
        templar = self.templar_class(loader=self.loader_class(), variables=names)
        return templar.template(self.trust(expression))

    def test_site_is_active_only_together_with_the_front(self) -> None:
        for relay, site, expected in (
            (True, True, True), (True, False, False), (False, True, False), (False, False, False),
            ("true", "true", True), (True, "false", False),
        ):
            value = self.evaluate(
                "{{ front_site_active | bool }}", front_relay_enabled=relay, front_site_enabled=site
            )
            self.assertIs(value, expected, (relay, site))

    def test_settings_file_is_what_the_generator_reads(self) -> None:
        import datetime

        task = self.tasks["Установка: настройки сайта FRONT"]
        for created in ("2026-11-28", datetime.date(2026, 11, 28)):
            text = self.evaluate(
                task["ansible.builtin.copy"]["content"],
                front_site_settings=task["vars"]["front_site_settings"],
                front_site_seed="ab" * 16,
                # Без кавычек в inventory YAML читает дату объектом, а не строкой.
                front_site_created=created,
                front_site_language="en",
                front_site_title='Линии & "углы"',
                front_client_domain="edge.example.invalid",
                front_origin_domain="origin.example.invalid",
                front_xhttp_path=XHTTP_PATH,
            )
            self.assertTrue(text.endswith("\n"))
            raw = json.loads(text)
            self.assertEqual(raw, {
                "seed": "ab" * 16, "created": "2026-11-28", "language": "en",
                "title": 'Линии & "углы"', "domain": "edge.example.invalid", "reserved": [XHTTP_PATH],
            })
            parsed = SITE.parse_config(raw)
            # Страницы называют имя, по которому подключаются клиенты, а не origin.
            self.assertEqual(parsed.domain, "edge.example.invalid")

    def test_path_assertions_hold_for_defaults_and_fail_for_dangerous_values(self) -> None:
        conditions = self.tasks["Проверка: каталоги сайта FRONT"]["ansible.builtin.assert"]["that"]
        self.assertTrue(all(self.evaluate("{{ " + condition + " }}") for condition in conditions))
        for key, value in (
            ("front_site_root", "/"), ("front_site_root", "/var/www/html"), ("front_site_root", "/var/www"),
            ("front_site_state_dir", "/var/lib"), ("front_site_config_path", "/etc/passwd"),
            ("front_site_command_path", "/usr/bin/python3"),
        ):
            results = [self.evaluate("{{ " + condition + " }}", **{key: value}) for condition in conditions]
            self.assertIn(False, results, f"{key}={value}")

    def test_incomplete_settings_fail_the_deploy(self) -> None:
        conditions = self.tasks["Проверка: настройки сайта FRONT"]["ansible.builtin.assert"]["that"]
        good = dict(front_site_seed="cd" * 16, front_site_created="2026-11-28", front_site_language="ru",
                    front_site_title="", front_client_domain="edge.example.invalid",
                    front_origin_domain="origin.example.invalid")
        self.assertTrue(all(self.evaluate("{{ " + condition + " }}", **good) for condition in conditions))
        for key, value in (("front_site_seed", ""), ("front_site_seed", "xyz"), ("front_site_created", ""),
                           ("front_site_language", "de"), ("front_site_title", "x" * 61)):
            results = [
                self.evaluate("{{ " + condition + " }}", **{**good, key: value}) for condition in conditions
            ]
            self.assertIn(False, results, f"{key}={value}")


def free_port() -> int:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def free_ports(count: int) -> list[int]:
    """Разные свободные порты. Сокеты открыты одновременно: взятые по очереди
    порты изредка совпадали, и nginx с одним портом на два сервера не запускался."""
    listeners = [socket.socket() for _ in range(count)]
    try:
        for listener in listeners:
            listener.bind(("127.0.0.1", 0))
        return [listener.getsockname()[1] for listener in listeners]
    finally:
        for listener in listeners:
            listener.close()


class Backend(http.server.BaseHTTPRequestHandler):
    """Вместо Xray: отвечает на любой запрос и показывает, что до него дошло."""

    def do_GET(self) -> None:  # noqa: N802 - имя задано http.server
        body = json.dumps({"path": self.path, "state": self.headers.get("X-Client-State-0", "")}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *arguments: object) -> None:
        return


class RealNginxTests(unittest.TestCase):
    """Конфигурация роли на настоящем nginx: то, что увидит проверяющий."""

    @classmethod
    def setUpClass(cls) -> None:
        binary = os.environ.get("KALIMERA_TEST_NGINX") or shutil.which("nginx") or "/usr/sbin/nginx"
        mime = os.environ.get("KALIMERA_TEST_NGINX_MIME") or "/etc/nginx/mime.types"
        openssl = shutil.which("openssl")
        if os.name == "nt" or not os.access(binary, os.X_OK) or not Path(mime).is_file() or not openssl:
            raise unittest.SkipTest("нужны nginx, его mime.types и openssl")
        cls.binary, cls.mime = binary, mime
        cls.directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.directory.cleanup)
        cls.base = Path(cls.directory.name)
        subprocess.run(
            [openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
             "-subj", "/CN=origin.example.invalid",
             "-keyout", str(cls.base / "key.pem"), "-out", str(cls.base / "cert.pem")],
            check=True, capture_output=True,
        )
        cls.backend_port = free_port()
        cls.backend = http.server.ThreadingHTTPServer(("127.0.0.1", cls.backend_port), Backend)
        threading.Thread(target=cls.backend.serve_forever, daemon=True).start()
        cls.addClassCleanup(cls.backend.server_close)
        cls.addClassCleanup(cls.backend.shutdown)
        cls.site_config = config(reserved=[XHTTP_PATH])
        cls.site = SITE.build_site(cls.site_config)
        (cls.base / "www").mkdir()
        SITE.build(cls.site_config, cls.base / "www" / "site", cls.base / "state")

    def start(self, site: bool) -> tuple[int, int]:
        """Запустить nginx с конфигурацией роли; вернуть порты HTTPS и HTTP."""
        tls_port, plain_port = free_ports(2)
        work = Path(tempfile.mkdtemp(dir=self.base))
        text = nginx_config(
            site,
            front_xhttp_listen_port=self.backend_port,
            front_origin_cert_path=str(self.base / "cert.pem"),
            front_origin_key_path=str(self.base / "key.pem"),
            front_site_root=str(self.base / "www" / "site"),
        )
        # Только адреса прослушивания: непривилегированный процесс не откроет
        # 80 и 443. Остальной текст - ровно тот, что получает сервер.
        text = text.replace("listen 443 ssl http2;", f"listen 127.0.0.1:{tls_port} ssl http2;")
        text = text.replace("listen 80;", f"listen 127.0.0.1:{plain_port};")
        text = text.replace("    listen [::]:443 ssl http2;\n", "").replace("    listen [::]:80;\n", "")
        (work / "site.conf").write_text(text, encoding="utf-8")
        (work / "nginx.conf").write_text(
            "daemon off;\nmaster_process off;\n"
            f"pid {work}/nginx.pid;\nerror_log {work}/error.log;\n"
            "events { worker_connections 64; }\n"
            "http {\n"
            f"    include {self.mime};\n    default_type application/octet-stream;\n"
            f"    client_body_temp_path {work}/body;\n    proxy_temp_path {work}/proxy;\n"
            f"    fastcgi_temp_path {work}/fastcgi;\n    uwsgi_temp_path {work}/uwsgi;\n"
            f"    scgi_temp_path {work}/scgi;\n"
            f"    include {work}/site.conf;\n"
            "}\n",
            encoding="utf-8",
        )
        command = [self.binary, "-p", str(work), "-c", str(work / "nginx.conf")]
        check = subprocess.run([*command, "-t"], capture_output=True, text=True, check=False)
        self.assertEqual(check.returncode, 0, check.stderr)
        process = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(process.wait)
        self.addCleanup(process.terminate)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                socket.create_connection(("127.0.0.1", tls_port), timeout=0.5).close()
                return tls_port, plain_port
            except OSError:
                if process.poll() is not None:
                    log = (work / "error.log").read_text(encoding="utf-8", errors="replace")
                    self.fail(f"nginx завершился: {log}")
                time.sleep(0.1)
        self.fail("nginx не начал принимать соединения")

    def fetch(self, port: int, path: str, method: str = "GET", headers: dict | None = None, tls: bool = True):
        if tls:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            connection = http.client.HTTPSConnection("127.0.0.1", port, timeout=10, context=context)
        else:
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        try:
            connection.request(method, path, headers={"Host": "origin.example.invalid", **(headers or {})})
            response = connection.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            connection.close()

    def test_probe_sees_a_working_site(self) -> None:
        port, plain = self.start(site=True)
        index = self.site["index.html"][0]

        status, headers, body = self.fetch(port, "/")
        self.assertEqual(status, 200)
        self.assertEqual(body, index)
        self.assertEqual(headers["Content-Type"], "text/html; charset=utf-8")
        self.assertEqual(headers["Cache-Control"], "max-age=600")
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(headers["X-Frame-Options"], "DENY")
        self.assertEqual(headers["X-Robots-Tag"], "noindex, nofollow")
        self.assertEqual(headers["Strict-Transport-Security"], "max-age=31536000")
        self.assertIn("default-src 'self'", headers["Content-Security-Policy"])
        self.assertIn("connect-src 'none'", headers["Content-Security-Policy"])
        self.assertNotIn("unsafe-inline", headers["Content-Security-Policy"])
        self.assertIn("Permissions-Policy", headers)
        self.assertIn("ETag", headers)
        self.assertIn("Last-Modified", headers)
        # Дата страницы - дата последнего изменения её содержимого, а не минута сборки.
        self.assertEqual(
            time.strptime(headers["Last-Modified"], "%a, %d %b %Y %H:%M:%S GMT")[:6],
            time.gmtime(self.site["index.html"][1])[:6],
        )

        status, headers, body = self.fetch(port, "/", headers={"Accept-Encoding": "gzip"})
        self.assertEqual(headers["Content-Encoding"], "gzip")
        self.assertEqual(headers["Vary"], "Accept-Encoding")
        self.assertEqual(gzip.decompress(body), index)

        status, headers, body = self.fetch(port, "/", method="HEAD")
        self.assertEqual((status, body), (200, b""))
        self.assertEqual(int(headers["Content-Length"]), len(index))

        etag = self.fetch(port, "/")[1]["ETag"]
        self.assertEqual(self.fetch(port, "/", headers={"If-None-Match": etag})[0], 304)

        # Каждый файл сайта отдаётся целиком, со своим типом и меткой noindex.
        kinds = {".html": "text/html; charset=utf-8", ".css": "text/css",
                 ".js": "application/javascript; charset=utf-8", ".svg": "image/svg+xml",
                 ".txt": "text/plain; charset=utf-8", ".png": "image/png", ".ico": "image/x-icon",
                 ".mp4": "video/mp4", ".flac": "audio/flac", ".pdf": "application/pdf"}
        for name, (data, _) in self.site.items():
            if name == "404.html":
                continue
            status, headers, body = self.fetch(port, "/" + name)
            self.assertEqual((status, body), (200, data), name)
            self.assertEqual(headers["Content-Type"], kinds[Path(name).suffix], name)
            self.assertEqual(headers["X-Robots-Tag"], "noindex, nofollow", name)
            self.assertEqual(headers["Strict-Transport-Security"], "max-age=31536000", name)
        style = next(name for name in self.site if name.endswith(".css"))
        self.assertEqual(self.fetch(port, "/" + style)[1]["Cache-Control"], "max-age=2592000")
        drawing = next(name for name in self.site if name.endswith(".svg") and "/" in name)
        status, headers, body = self.fetch(port, "/" + drawing, headers={"Accept-Encoding": "gzip"})
        self.assertEqual(headers.get("Content-Encoding"), "gzip")
        self.assertEqual(gzip.decompress(body), self.site[drawing][0])

        # Ролики перематываются: Nginx отвечает на запрос диапазона байтов, и
        # видео не сжимается на лету (иначе диапазоны перестали бы работать).
        video = next(name for name in self.site if name.endswith(".mp4"))
        status, headers, body = self.fetch(port, "/" + video, headers={"Range": "bytes=100-199",
                                                                       "Accept-Encoding": "gzip"})
        self.assertEqual(status, 206)
        self.assertEqual(body, self.site[video][0][100:200])
        self.assertEqual(headers["Content-Range"], f"bytes 100-199/{len(self.site[video][0])}")
        self.assertNotIn("Content-Encoding", headers)
        self.assertEqual(headers["Cache-Control"], "max-age=2592000")

        # Страницы открываются по тем адресам, которые стоят в ссылках.
        for target in page_links(index).targets:
            if target.startswith("/"):
                self.assertEqual(self.fetch(port, target.split("#", 1)[0])[0], 200, target)

        # Несуществующий адрес: своя страница 404, а не заглушка nginx.
        missing = self.site["404.html"][0]
        # Каталоги без index.html (файлы медиатеки, стили) - тоже 404 сайта, а
        # не стандартная страница 403 nginx.
        bare = sorted({"/" + str(Path(name).parent) + "/" for name in self.site if "/" in name} -
                      {"/" + str(Path(name).parent) + "/" for name in self.site if name.endswith("/index.html")})
        self.assertTrue(bare)
        for path in ("/no-such-page", "/wp-login.php", "/.env", "/404.html", "/a/b/c/", "/sitemap.xml", *bare):
            status, headers, body = self.fetch(port, path)
            self.assertEqual((status, body), (404, missing), path)
            self.assertEqual(headers["Content-Type"], "text/html; charset=utf-8")
            # Страница 404 несёт те же заголовки безопасности, что и обычные.
            self.assertIn("default-src 'self'", headers["Content-Security-Policy"])
            self.assertEqual(headers["X-Frame-Options"], "DENY")
            self.assertEqual(headers["X-Robots-Tag"], "noindex, nofollow")
            self.assertEqual(headers["Strict-Transport-Security"], "max-age=31536000")

        # Каталог без завершающей косой черты - перенаправление, как у обычного сайта.
        folder = next((name.split("/")[0] for name in self.site if name.count("/") == 1
                       and name.endswith("/index.html")), None)
        if folder:
            status, headers, _ = self.fetch(port, "/" + folder)
            self.assertEqual(status, 301)
            self.assertTrue(headers["Location"].endswith(f"/{folder}/"), headers["Location"])

        self.assertEqual(self.fetch(port, "/", method="POST")[0], 405)

        # По HTTP сайт не отдаётся: порт 80 отвечает только перенаправлением на
        # HTTPS, без страницы и без заголовков сайта, в том числе на адрес
        # существующей страницы и на путь XHTTP.
        for path in ("/some/page", "/", "/" + style, f"{XHTTP_PATH}/0"):
            status, headers, body = self.fetch(plain, path, tls=False)
            self.assertEqual(status, 301, path)
            self.assertEqual(headers["Location"], f"https://origin.example.invalid{path}", path)
            self.assertNotIn(index, body)
            for header in ("Strict-Transport-Security", "Content-Security-Policy", "X-Robots-Tag"):
                self.assertNotIn(header, headers, path)

    def test_xhttp_path_still_reaches_the_backend(self) -> None:
        for site in (True, False):
            port, _ = self.start(site=site)
            payload = "A" * 2900
            status, headers, body = self.fetch(
                port, f"{XHTTP_PATH}/0?x=1", headers={"X-Client-State-0": payload, "Accept-Encoding": "gzip"}
            )
            self.assertEqual(status, 200, site)
            answer = json.loads(body)
            self.assertEqual(answer, {"path": f"{XHTTP_PATH}/0?x=1", "state": payload})
            # Ответ Xray не получает заголовков сайта и не сжимается.
            for header in ("Cache-Control", "X-Content-Type-Options", "Content-Security-Policy", "X-Frame-Options",
                           "X-Robots-Tag", "Strict-Transport-Security", "Content-Encoding"):
                self.assertNotIn(header, headers)
            self.assertEqual(headers["Content-Type"], "application/octet-stream")

    def test_without_the_site_the_answer_is_the_old_404(self) -> None:
        port, _ = self.start(site=False)
        status, headers, body = self.fetch(port, "/")
        self.assertEqual(status, 404)
        self.assertIn(b"<center>nginx", body)

    def test_alpn_offers_http2(self) -> None:
        port, _ = self.start(site=True)
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.set_alpn_protocols(["h2", "http/1.1"])
        with socket.create_connection(("127.0.0.1", port), timeout=10) as raw:
            with context.wrap_socket(raw, server_hostname="origin.example.invalid") as secured:
                self.assertEqual(secured.selected_alpn_protocol(), "h2")


if __name__ == "__main__":
    unittest.main()
