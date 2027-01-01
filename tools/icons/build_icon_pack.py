#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 UltimateOTP contributors
# SPDX-License-Identifier: GPL-3.0-or-later
"""Builds the issuer icon pack from Simple Icons (CC0 1.0) and the logos of 2fa.directory (MIT).

Usage: build_icon_pack.py <simple-icons package dir> <twofactorauth checkout> <android/app dir>

Needs `usvg` and `resvg` (https://github.com/linebender/resvg) in PATH, and Pillow and numpy.

Writes src/main/resources/issuer-icons/: `index.txt`, one line per icon sorted by title
(key, title, tile colour, kind, names), and `NN.txt`, the drawings of SHARD icons each, one line per
icon in the same order. Each logo of 2fa.directory is reduced to plain paths and then drawn again and
compared with the original: one that does not look the same is left out. See docs/icons.md.
"""
import io
import json
import math
import re
import shutil
import subprocess
import sys
import tempfile
import unicodedata
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import numpy as np
from PIL import Image

SHARD = 48
BOX = 96  # viewport of the colour logos
CHECK = 96  # pixels of the comparison
MAX_ERROR = 0.012  # mean difference per pixel, 0 to 1
MAX_BYTES = 20_000
# The app is sold: only logos whose licence lets anybody use, change and sell them, with no more than a credit.
# An entry without a licence has none of its own: it is covered by the CC0 of Simple Icons.
LICENCES = {"CC0-1.0", "Unlicense", "MIT", "Apache-2.0", "BSD-3-Clause", "MPL-2.0", "CC-BY-2.5", "CC-BY-3.0", "CC-BY-4.0"}
SVG = "{http://www.w3.org/2000/svg}"
IDENTITY = (1.0, 0.0, 0.0, 1.0, 0.0, 0.0)


def squash(text: str) -> str:
    """The same as IssuerIcons.squash in the app."""
    return "".join(c for c in unicodedata.normalize("NFD", text) if c.isalnum()).lower()


SLUG_LETTERS = str.maketrans(
    {"+": "plus", ".": "dot", "&": "and", "đ": "d", "ħ": "h", "ı": "i", "ĸ": "k", "ŀ": "l", "ł": "l", "ß": "ss", "ŧ": "t", "ø": "o"}
)


def slug_of(title: str) -> str:
    """The file name Simple Icons gives a brand (its own titleToSlug)."""
    plain = unicodedata.normalize("NFD", title.lower().translate(SLUG_LETTERS))
    return re.sub(r"[^a-z0-9]", "", plain)


def number(value: float, digits: int = 1) -> str:
    text = f"{value:.{digits}f}".rstrip("0").rstrip(".") if digits else str(round(value))
    return "0" if text in ("-0", "") else text


def multiply(a: tuple, b: tuple) -> tuple:
    return (
        a[0] * b[0] + a[2] * b[1], a[1] * b[0] + a[3] * b[1],
        a[0] * b[2] + a[2] * b[3], a[1] * b[2] + a[3] * b[3],
        a[0] * b[4] + a[2] * b[5] + a[4], a[1] * b[4] + a[3] * b[5] + a[5],
    )


def matrix(text: str | None) -> tuple:
    """usvg only writes matrix(...)."""
    return tuple(float(v) for v in re.findall(r"-?[\d.]+(?:e-?\d+)?", text)) if text else IDENTITY


def point(m: tuple, x: float, y: float) -> tuple:
    return m[0] * x + m[2] * y + m[4], m[1] * x + m[3] * y + m[5]


def scale(m: tuple) -> float:
    return math.sqrt(abs(m[0] * m[3] - m[1] * m[2]))


def path_data(d: str, m: tuple) -> str:
    """usvg only writes absolute M, L, C, Q and Z."""
    out, last = [], None
    for command, args in re.findall(r"([MLCQZ])([^MLCQZ]*)", d):
        values = [float(v) for v in args.split()]
        points = [point(m, *values[i : i + 2]) for i in range(0, len(values), 2)]
        text = " ".join(f"{number(x)} {number(y)}" for x, y in points)
        if command == "L" and text == last:
            continue
        last = " ".join(text.split(" ")[-2:])
        out.append(command + text)
    return "".join(out).replace(" -", "-")


def colour(value: str, opacity: float) -> str:
    return value.lstrip("#").lower() + ("" if opacity > 0.996 else f"{round(opacity * 255):02x}")


def paint(node: ET.Element, kind: str, opacity: float, m: tuple, gradients: dict) -> str | None:
    """`rrggbb[aa]`, or `l|r,<geometry>,<offset>,<colour>...`; None when nothing is painted."""
    value = node.get(kind, "none" if kind == "stroke" else "#000000")
    opacity *= float(node.get(f"{kind}-opacity", 1))
    if value == "none":
        return None
    if value.startswith("#"):
        return colour(value, opacity)
    source = gradients[re.search(r"#([^)\"']+)", value).group(1)]
    g = multiply(m, matrix(source.get("gradientTransform")))
    if source.tag == SVG + "linearGradient":
        x1, y1, x2, y2 = (float(source.get(k)) for k in ("x1", "y1", "x2", "y2"))
        start = point(g, x1, y1)
        # The colour bands stay perpendicular to the line after any transform.
        dx, dy = x2 - x1, y2 - y1
        side = (g[0] * -dy + g[2] * dx, g[1] * -dy + g[3] * dx)
        end = point(g, x2, y2)
        normal = (-side[1], side[0])
        length = normal[0] ** 2 + normal[1] ** 2 or 1
        k = ((end[0] - start[0]) * normal[0] + (end[1] - start[1]) * normal[1]) / length
        geometry = [*start, start[0] + normal[0] * k, start[1] + normal[1] * k]
        head = "l"
    else:
        centre = point(g, float(source.get("cx")), float(source.get("cy")))
        geometry = [*centre, float(source.get("r")) * scale(g)]
        head = "r"
    stops = []
    for stop in source.findall(SVG + "stop"):
        stops.append(number(float(stop.get("offset", 0)), 3))
        stops.append(colour(stop.get("stop-color"), opacity * float(stop.get("stop-opacity", 1))))
    return ",".join([head, *(number(v) for v in geometry), *stops])


def reduce(svg: str) -> list[dict]:
    """The paths of a usvg document in a BOX x BOX viewport."""
    root = ET.fromstring(svg)
    width, height = float(root.get("width")), float(root.get("height"))
    k = BOX / max(width, height)
    base = (k, 0, 0, k, (BOX - width * k) / 2, (BOX - height * k) / 2)
    gradients = {n.get("id"): n for n in root.iter() if n.tag in (SVG + "linearGradient", SVG + "radialGradient")}
    paths = []

    def walk(node: ET.Element, m: tuple, opacity: float) -> None:
        if node.tag == SVG + "defs":
            return
        m = multiply(m, matrix(node.get("transform")))
        opacity *= float(node.get("opacity", 1))
        if node.tag == SVG + "path" and node.get("visibility", "visible") == "visible":
            data = path_data(node.get("d"), m)
            fill = paint(node, "fill", opacity, m, gradients)
            stroke = paint(node, "stroke", opacity, m, gradients)
            if fill:
                paths.append({"paint": fill, "rule": "e" if node.get("fill-rule") == "evenodd" else "n", "d": data})
            if stroke:
                if node.get("stroke-dasharray"):
                    raise ValueError("dashes")
                ends = {"butt": "b", "round": "r", "square": "s"}[node.get("stroke-linecap", "butt")]
                joins = {"miter": "m", "round": "r", "bevel": "b"}.get(node.get("stroke-linejoin", "miter"), "m")
                w = float(node.get("stroke-width", 1)) * scale(m)
                paths.append({"paint": stroke, "rule": f"{number(w, 2)}{ends}{joins}", "d": data})
        for child in node:
            walk(child, m, opacity)

    for child in root:
        walk(child, base, 1.0)
    # Neighbours with the same paint stay apart: where they overlap, joining them could make a hole.
    return paths


def svg_of(paths: list[dict]) -> str:
    """The reduced drawing as SVG, to compare it with the original."""
    defs, body = [], []
    for i, p in enumerate(paths):
        value = p["paint"]
        if value[1] == ",":
            fields = value.split(",")
            count = 4 if fields[0] == "l" else 3
            geometry, stops = fields[1 : 1 + count], fields[1 + count :]
            names = ("x1", "y1", "x2", "y2") if count == 4 else ("cx", "cy", "r")
            tag = "linearGradient" if count == 4 else "radialGradient"
            inner = "".join(
                f'<stop offset="{o}" stop-color="#{c[:6]}" stop-opacity="{int(c[6:] or "ff", 16) / 255}"/>'
                for o, c in zip(stops[::2], stops[1::2])
            )
            attributes = " ".join(f'{n}="{v}"' for n, v in zip(names, geometry))
            defs.append(f'<{tag} id="g{i}" gradientUnits="userSpaceOnUse" {attributes}>{inner}</{tag}>')
            ink, opacity = f"url(#g{i})", 1
        else:
            ink, opacity = f"#{value[:6]}", int(value[6:] or "ff", 16) / 255
        rule = p["rule"]
        if rule in "ne":
            style = f'fill="{ink}" fill-opacity="{opacity}" fill-rule="{"evenodd" if rule == "e" else "nonzero"}"'
        else:
            cap = {"b": "butt", "r": "round", "s": "square"}[rule[-2]]
            join = {"m": "miter", "r": "round", "b": "bevel"}[rule[-1]]
            style = (
                f'fill="none" stroke="{ink}" stroke-opacity="{opacity}" stroke-width="{rule[:-2]}"'
                f' stroke-linecap="{cap}" stroke-linejoin="{join}"'
            )
        body.append(f'<path {style} d="{p["d"]}"/>')
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {BOX} {BOX}" width="{BOX}" height="{BOX}">'
        f"<defs>{''.join(defs)}</defs>{''.join(body)}</svg>"
    )


def squared(svg: str) -> str:
    """A usvg document centred in a square, as the reduced one is."""
    head = re.match(r"<svg[^>]*>", svg).group(0)
    width, height = (float(re.search(rf'{n}="([^"]+)"', head).group(1)) for n in ("width", "height"))
    side = max(width, height)
    box = f"{(width - side) / 2} {(height - side) / 2} {side} {side}"
    plain = re.sub(r' (width|height|viewBox)="[^"]*"', "", head)
    return plain[:-1] + f' viewBox="{box}" width="{BOX}" height="{BOX}">' + svg[len(head) :]


def render(svg: str) -> np.ndarray:
    """RGBA, 0 to 1, colours multiplied by alpha."""
    png = subprocess.run(
        ["resvg", "-", "-c", "-w", str(CHECK), "-h", str(CHECK)], input=svg.encode(), capture_output=True, check=True
    ).stdout
    pixels = np.asarray(Image.open(io.BytesIO(png)).convert("RGBA"), dtype=np.float32) / 255
    return np.concatenate([pixels[..., :3] * pixels[..., 3:], pixels[..., 3:]], axis=2)


def tile_for(pixels: np.ndarray) -> str:
    """White, unless most of the logo would be lost on it."""
    alpha = pixels[..., 3]
    solid = alpha > 0.5
    if not solid.any():
        raise ValueError("empty")
    rgb = pixels[..., :3][solid] / alpha[solid][:, None]
    return "111418" if (rgb.min(axis=1) > 0.82).mean() > 0.6 else "ffffff"


def colour_logo(file: Path) -> tuple[str, str]:
    """(tile colour, drawing) of a logo of 2fa.directory; raises when it cannot be drawn faithfully."""
    plain = subprocess.run(["usvg", str(file), "-c"], capture_output=True, check=True, text=True).stdout
    paths = reduce(plain)
    pixels = render(squared(plain))
    error = float(np.abs(pixels - render(svg_of(paths))).mean())
    if error > MAX_ERROR:
        raise ValueError(f"differs {error:.3f}")
    drawing = ";".join(f"{p['paint']}:{p['rule']}:{p['d']}" for p in paths)
    if len(drawing) > MAX_BYTES:
        raise ValueError(f"{len(drawing)} bytes")
    return tile_for(pixels), drawing


def main() -> None:
    package, directory, app = (Path(a) for a in sys.argv[1:4])
    for tool in ("usvg", "resvg"):
        if not shutil.which(tool):
            sys.exit(f"{tool} is not in PATH")
    icons: dict[str, dict] = {}
    names: dict[str, str] = {}  # name -> key

    def add(key: str, icon: dict, aliases: list[str]) -> None:
        icons[key] = icon
        names[key] = key
        icon["names"] = []
        for alias in aliases:
            if alias and alias not in names:
                names[alias] = key
                icon["names"].append(alias)

    entries = json.loads((package / "data/simple-icons.json").read_text())
    simple, refused, credits = [], set(), []
    for entry in entries:
        licence = entry.get("license") or {}
        if licence and licence["type"] not in LICENCES:
            # Out in both collections: another copy of the same logo does not change its terms.
            refused.add(squash(entry["title"]))
            continue
        if licence.get("type", "CC0-1.0") not in ("CC0-1.0", "Unlicense"):
            credits.append(f"{entry['title']}: {licence['type']}, {licence.get('url') or entry['source']}")
        slug = entry.get("slug") or slug_of(entry["title"])
        svg = (package / "icons" / f"{slug}.svg").read_text()
        assert 'viewBox="0 0 24 24"' in svg, slug
        drawing = re.search(r'<path d="([^"]+)"', svg).group(1)
        if len(drawing) > MAX_BYTES:
            print("left out", slug, len(drawing), "bytes")
            continue
        simple.append((slug, entry, drawing))
    taken = {slug for slug, _, _ in simple}
    for slug, entry, drawing in simple:
        others = [entry["title"], *(entry.get("aliases") or {}).get("aka", []), *(entry.get("aliases") or {}).get("old", [])]
        aliases = [a for a in (squash(o) for o in others) if a not in taken]
        add(slug, {"title": entry["title"], "tile": entry["hex"].lower(), "kind": "m", "drawing": drawing}, aliases)

    work = []
    for file in sorted(directory.glob("entries/*/*.json")):
        title, data = next(iter(json.loads(file.read_text()).items()))
        domain = data["domain"]
        image = data.get("img") or f"{domain}.svg"
        logo = directory / "img" / image[0] / image
        domains = [domain, *data.get("additional-domains", [])]
        labels = [squash(d.split(".")[0]) for d in domains if d.count(".") == 1]
        if logo.suffix == ".svg" and logo.exists():
            work.append((title, domain, domains, labels, logo))

    work = [job for job in work if not refused & {squash(job[0]), *job[3]}]

    def convert(job: tuple) -> object:
        try:
            return colour_logo(job[4])
        except (ValueError, KeyError, subprocess.CalledProcessError) as error:
            return error

    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(convert, work))
    left_out = []
    for (title, domain, domains, labels, _), result in zip(work, results):
        known = next((names[n] for n in (squash(title), *labels) if n in names), None)
        if known and icons[known]["kind"] == "m":
            # One look per brand: the mark of Simple Icons, which also gets the domains.
            for d in domains:
                if d not in names:
                    names[d] = known
                    icons[known]["names"].append(d)
            continue
        if isinstance(result, Exception):
            left_out.append((domain, str(result)[:40]))
            continue
        key = squash(title)
        if not key or key in names:
            key = squash(domain)
        if key in names:
            continue
        add(key, {"title": title, "tile": result[0], "kind": "c", "drawing": result[1]}, [*labels, *domains])

    out = app / "src/main/resources/issuer-icons"
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    rows = sorted(icons.items(), key=lambda i: (i[1]["title"].lower(), i[0]))
    for _, icon in rows:
        assert not re.search(r"[\t\n]", icon["title"] + icon["drawing"])
    (out / "index.txt").write_text(
        "".join(f"{k}\t{i['title']}\t{i['tile']}\t{i['kind']}\t{' '.join(i['names'])}\n" for k, i in rows)
    )
    (out / "credits.txt").write_text(
        "Simple Icons, https://simpleicons.org, CC0 1.0.\n\n"
        "2fa.directory, https://github.com/2factorauth/twofactorauth, MIT. Logos turned into plain paths.\n\n"
        + re.sub(r"\n#[^\n]*\n", "\n\n", "\n" + (directory / "LICENSE.md").read_text()).replace("### ", "").strip()
        + "\n\nLogos of Simple Icons with a licence of their own, in one colour:\n\n"
        + "\n".join(credits)
        + "\n\nEvery brand belongs to its owner. It is only shown to identify the service of an account.\n"
    )
    for start in range(0, len(rows), SHARD):
        (out / f"{start // SHARD}.txt").write_text("".join(i["drawing"] + "\n" for _, i in rows[start : start + SHARD]))
    print(len(rows), "icons,", sum(i["kind"] == "c" for _, i in rows), "in colour")
    print("licence:", len(refused), "brands left out; drawing:", len(left_out), *left_out, sep="\n  ")


main()
