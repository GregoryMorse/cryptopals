"""The challenge 1 film. Run via python -m manimext render 1.1."""

import os

from manim import (
    DEGREES,
    DOWN,
    LEFT,
    OUT,
    RIGHT,
    UP,
    FadeIn,
    FadeOut,
    Line,
    Rectangle,
    RoundedRectangle,
    Scene,
    SurroundingRectangle,
    Transform,
    TransformFromCopy,
    VGroup,
    config,
)

from manimext.plan import ROOT
from manimext.source import region
from manimext.theme import (
    AMBER,
    BG,
    BLUE,
    MUTED,
    ROSE,
    TEAL,
    CodePanel,
    card,
    fit,
    label,
    math,
)
from Python.Set1.Solution1_1 import EXPECTED_BASE64, INPUT_HEX
from VideoPlan.Video1_1 import PLAN


def stack(*items, buff=0.3):
    return VGroup(*items).arrange(DOWN, buff=buff)


def encoded_block(caption, value, color, line_length=48):
    lines = stack(
        *[
            label(value[i : i + line_length], 26, color, mono=True)
            for i in range(0, len(value), line_length)
        ],
        buff=0.13,
    )
    return stack(label(caption, 20, MUTED), lines, buff=0.2)


def bit_grid(group_size: int):
    bits = "".join(f"{byte:08b}" for byte in bytes.fromhex("49276d"))
    groups = []
    for start in range(0, 24, group_size):
        cells = []
        for index in range(start, start + group_size):
            color = (TEAL, AMBER, BLUE)[index // 8]
            rect = Rectangle(
                width=0.34,
                height=0.56,
                stroke_width=1,
                stroke_color=color,
                fill_color=color,
                fill_opacity=0.07,
            )
            cells.append(VGroup(rect, label(bits[index], 25, color, mono=True)))
        groups.append(VGroup(*cells).arrange(RIGHT, buff=0.025))
    return VGroup(*groups).arrange(RIGHT, buff=0.26)


def reference_table():
    from Python.Set1.Solution1_1 import BASE64_ALPHABET

    columns, rows = [], {}
    for block in range(4):
        panel = RoundedRectangle(
            width=2.8,
            height=5.5,
            corner_radius=0.12,
            fill_color="#121B2E",
            fill_opacity=1,
            stroke_color="#273451",
            stroke_width=1,
        )
        contents = VGroup(panel)
        contents.add(
            label(
                f"{block * 16:02d} - {block * 16 + 15:02d}", 19, TEAL, mono=True
            ).move_to([0, 2.48, 0])
        )
        for text, x in (("INDEX", -1.03), ("SIX BITS", -0.08), ("CHAR", 1.04)):
            contents.add(label(text, 13, MUTED, mono=True).move_to([x, 2.15, 0]))
        for offset in range(16):
            index = block * 16 + offset
            color = (
                BLUE
                if index < 26
                else TEAL
                if index < 52
                else AMBER
                if index < 62
                else ROSE
            )
            y = 1.83 - offset * 0.285
            row = VGroup(
                label(f"{index:02d}", 21, MUTED, mono=True).move_to([-1.03, y, 0]),
                label(f"{index:06b}", 21, color, mono=True).move_to([-0.08, y, 0]),
                label(BASE64_ALPHABET[index], 20, color, mono=True).move_to(
                    [1.04, y, 0]
                ),
            )
            rows[index] = row
            contents.add(row)
        columns.append(contents)
    table = VGroup(*columns).arrange(RIGHT, buff=0.16)
    note = label(
        "64 indices. Six bits each. '=' is padding, outside this alphabet.", 19, MUTED
    )
    result = stack(table, note, reference_source(), buff=0.16)
    result.reference_rows = rows
    return result


def reference_page(first):
    from Python.Set1.Solution1_1 import BASE64_ALPHABET

    columns, rows = [], {}
    for block in range(2):
        entries = []
        entries.append(label("INDEX    SIX BITS    CHAR", 22, MUTED, mono=True))
        for index in range(first + block * 8, first + (block + 1) * 8):
            color = (
                BLUE
                if index < 26
                else TEAL
                if index < 52
                else AMBER
                if index < 62
                else ROSE
            )
            row = VGroup(
                label(f"{index:02d}", 34, MUTED, mono=True),
                label(f"{index:06b}", 34, color, mono=True),
                label(BASE64_ALPHABET[index], 38, color, mono=True),
            ).arrange(RIGHT, buff=0.65)
            rows[index] = row
            entries.append(row)
        columns.append(stack(*entries, buff=0.17))
    grid = VGroup(*columns).arrange(RIGHT, buff=0.9, aligned_edge=UP)
    title = label(f"INDICES {first:02d} - {first + 15:02d}", 25, TEAL, mono=True)
    source = reference_source()
    result = stack(title, grid, source, buff=0.22)
    result.reference_rows = rows
    return result


def reference_source():
    return stack(
        label("Official standard: RFC 4648 / section 4 / Table 1", 20, BLUE),
        label(PLAN.visuals["reference"]["source"], 21, TEAL, mono=True),
        buff=0.1,
    )


def terminal_panel(language, command):
    from manimext.executions import load_result

    result = load_result(PLAN, language)
    background = RoundedRectangle(
        width=11.6,
        height=1.15,
        corner_radius=0.1,
        fill_color="#080D18",
        fill_opacity=1,
        stroke_color="#334260",
        stroke_width=1,
    )
    prompt = fit(label("$ " + command, 18, BLUE, mono=True), width=9, height=0.18)
    prompt.move_to([-5.45 + prompt.width / 2, 0.35, 0])
    text = result["stdout"]
    wrapped = "\n".join(text[i : i + 32] for i in range(0, len(text), 32))
    output = fit(label(wrapped, 26, AMBER, mono=True), width=9.5, height=0.56)
    output.move_to([-5.45 + output.width / 2, -0.12, 0])
    badge = label("MATCH / EXIT 0", 12, TEAL, mono=True)
    badge.move_to([4.85, 0.35, 0])
    return VGroup(background, prompt, output, badge)


class Challenge1_1(Scene):
    def construct(self):
        config.background_color = BG
        self.camera.background_color = BG
        self.banner = label("CRYPTOPALS  /  01", 19, TEAL, mono=True)
        self.banner.to_corner(UP + LEFT, buff=0.55)
        footer = label(
            "Gregory Morse   \u00b7   github.com/GregoryMorse/cryptopals", 16, MUTED
        )
        footer.to_edge(DOWN, buff=0.28)
        divider = Line([-6.2, 2.65, 0], [6.2, 2.65, 0], color="#273451", stroke_width=1)
        self.add(self.banner, footer, divider)
        self.current = VGroup()
        only = os.environ.get("MANIMEXT_CUE")
        for cue in PLAN.cues:
            if only and cue.key != only:
                continue
            self.next_section(cue.key)
            start = self.time
            heading = fit(label(cue.title, 36), width=12.1, height=0.5)
            heading.move_to([0, 3.03, 0])
            if cue.key in PLAN.visuals and "steps" in PLAN.visuals[cue.key]:
                self.program(cue, heading, start)
            else:
                content = self.content(cue.key)
                fit(content, width=11.8, height=4.65).move_to([0, 0.2, 0])
                if cue.key == "bits":
                    bit_target = content[3].copy()
                    content[3].set_opacity(0)
                if cue.key == "manual":
                    groups = PLAN.visuals["manual"]["line_groups"]
                    for first, last in groups:
                        content.line_group(first, last).set_opacity(0).shift(UP * 0.06)
                self.play(FadeOut(self.current), FadeIn(heading), run_time=0.35)
                if isinstance(content, CodePanel):
                    self.drop(content)
                else:
                    self.play(FadeIn(content, shift=UP * 0.12), run_time=0.5)
                self.current = VGroup(heading, content)
                if cue.key == "bits":
                    upper, lower = content[1], content[3]
                    self.wait(1)
                    source_cells = [cell for group in upper for cell in group]
                    target_cells = [cell for group in bit_target for cell in group]
                    self.play(
                        *[
                            TransformFromCopy(source, target)
                            for source, target in zip(
                                source_cells, target_cells, strict=True
                            )
                        ],
                        run_time=2,
                    )
                    lower.become(bit_target)
                    self.remove(*target_cells)
                if cue.key == "manual":
                    settings = PLAN.visuals["manual"]
                    for when, (first, last) in zip(
                        settings["reveal_at"], settings["line_groups"], strict=True
                    ):
                        self.until(start, when)
                        group = content.line_group(first, last)
                        self.play(
                            group.animate.shift(DOWN * 0.06).set_opacity(1),
                            run_time=0.65,
                        )
                        highlight = content.highlight(first, last)
                        self.play(FadeIn(highlight), run_time=0.2)
                        self.wait(0.5)
                        self.play(FadeOut(highlight), run_time=0.2)
                if cue.key == "reference":
                    settings = PLAN.visuals["reference"]
                    for when, first, index in zip(
                        settings["page_at"],
                        settings["page_indices"],
                        settings["highlight_indices"],
                        strict=True,
                    ):
                        self.until(start, when)
                        page = reference_page(first)
                        fit(page, width=11.8, height=4.65).move_to([0, 0.2, 0])
                        self.play(
                            FadeOut(content),
                            FadeIn(page, shift=UP * 0.12),
                            run_time=0.5,
                        )
                        content = page
                        self.current = VGroup(heading, content)
                        highlight = SurroundingRectangle(
                            content.reference_rows[index],
                            color=TEAL,
                            buff=0.06,
                            fill_color=TEAL,
                            fill_opacity=0.12,
                            stroke_width=1.5,
                        )
                        self.play(FadeIn(highlight), run_time=0.25)
                        self.wait(1.25)
                        self.play(FadeOut(highlight), run_time=0.25)
                    self.until(start, 41)
                    complete = reference_table()
                    fit(complete, width=11.8, height=4.65).move_to([0, 0.2, 0])
                    self.play(FadeOut(content), FadeIn(complete), run_time=0.5)
                    self.current = VGroup(heading, complete)
            self.until(start, cue.duration - 0.4)
            self.play(FadeOut(self.current), run_time=0.4)
            self.current = VGroup()
            self.until(start, cue.duration)
            if self.time > start + cue.duration + 1 / config.frame_rate:
                raise ValueError(f"Animations overrun cue {cue.key}")

    def until(self, start, when):
        remaining = start + when - self.time
        if remaining > 0:
            frames = round(remaining * config.frame_rate)
            if frames:
                self.wait((frames + 0.0001) / config.frame_rate)

    def drop(self, panel):
        target = panel.copy()
        panel.rotate(12 * DEGREES, axis=RIGHT).rotate(-5 * DEGREES, axis=OUT)
        panel.scale(0.96).shift(UP * 0.38 + LEFT * 0.1).set_opacity(0)
        self.play(Transform(panel, target), run_time=0.7)

    def program(self, cue, heading, start):
        settings = PLAN.visuals[cue.key]
        self.play(FadeOut(self.current), FadeIn(heading), run_time=0.4)
        current = VGroup()
        steps = settings["steps"]
        for index, step in enumerate(steps):
            source = "\n\n".join(
                region(ROOT / step["source"], name) for name in step["regions"]
            )
            lines = [line for line in source.splitlines() if "video:" not in line]
            while lines and not lines[-1].strip():
                lines.pop()
            following = (
                steps[index + 1]["at"]
                if index + 1 < len(steps)
                else settings["terminal_at"]
            )
            maximum = PLAN.visuals["entrance"]["max_lines_per_page"]
            page_count = (len(lines) + maximum - 1) // maximum
            page_size = (len(lines) + page_count - 1) // page_count
            for page, first in enumerate(range(0, len(lines), page_size)):
                when = step["at"] + page * (following - step["at"]) / page_count
                self.until(start, when)
                page_lines = lines[first : first + page_size]
                panel = CodePanel(
                    "\n".join(page_lines),
                    settings["language"],
                    step["source"],
                    width=11.5,
                    height=3.55,
                    font_size=40,
                    first_line=first + 1,
                )
                fit(panel, width=11.6, height=3.5).move_to([0, 0.55, 0])
                suffix = (
                    f" / lines {first + 1}-{first + len(page_lines)}"
                    if page_count > 1
                    else ""
                )
                caption = fit(
                    label(step["caption"] + suffix, 18, MUTED, mono=True), width=11.8
                )
                caption.move_to([0, 2.42, 0])
                count = len(panel.listing.code_lines)
                size = max(1, (count + 1) // 2)
                groups = [(1, size), (size + 1, count)] if count > 6 else [(1, count)]
                for a, b in groups:
                    panel.line_group(a, b).set_opacity(0).shift(UP * 0.06)
                self.play(FadeOut(current), FadeIn(caption), run_time=0.2)
                self.drop(panel)
                current = VGroup(panel, caption)
                self.current = VGroup(heading, current)
                for group_index, (a, b) in enumerate(groups):
                    if group_index:
                        self.until(
                            start, when + 0.45 * (following - step["at"]) / page_count
                        )
                    self.play(
                        panel.line_group(a, b)
                        .animate.shift(DOWN * 0.06)
                        .set_opacity(1),
                        run_time=0.5,
                    )
        self.until(start, settings["terminal_at"])
        if not settings.get("terminal", True):
            return
        terminal = terminal_panel(settings["language"], settings["terminal_command"])
        terminal.move_to([0, -1.7, 0])
        self.play(FadeIn(terminal, shift=UP * 0.2), run_time=0.6)
        self.current.add(terminal)

    def content(self, key):
        if key == "reference":
            return reference_table()
        if key in ("hook", "problem", "outro"):
            result = stack(
                encoded_block("HEXADECIMAL  /  96 DIGITS", INPUT_HEX, AMBER),
                math(
                    r"\text{hex} \longrightarrow \underbrace{\text{48 raw bytes}}"
                    r"_{\text{the payload}} \longrightarrow \text{Base64}",
                    32,
                ),
                encoded_block("BASE64  /  64 SYMBOLS", EXPECTED_BASE64, TEAL, 32),
                label("No key. No secrecy. Every bit preserved.", 25, BLUE),
                buff=0.36,
            )
            if key == "outro":
                result.add(
                    label(
                        "Next: Fixed XOR   ·   Code + proof linked below", 22, MUTED
                    ).next_to(result, DOWN, buff=0.35)
                )
            return result
        if key == "hex":
            examples = VGroup(
                *[
                    card(name, bits, color, width=3.5)
                    for name, bits, color in (
                        ("0x49  =  73", "0100 1001", TEAL),
                        ("0x27  =  39", "0010 0111", AMBER),
                        ("0x6d  = 109", "0110 1101", BLUE),
                    )
                ]
            ).arrange(RIGHT, buff=0.35)
            return stack(
                math(r"16=2^4 \qquad 256=2^8"),
                examples,
                math(
                    r"\underbrace{4}_{\text{high nibble}} \cdot 16"
                    r"+\underbrace{9}_{\text{low nibble}}=73",
                    34,
                ),
                label("Decode pairs. Keep the byte order.", 28, MUTED),
                buff=0.6,
            )
        if key == "bits":
            lower = bit_grid(6)
            indices = VGroup(
                *[
                    label(str(value), 26, TEAL, mono=True).move_to(
                        [group.get_x(), 0, 0]
                    )
                    for group, value in zip(lower, (18, 18, 29, 45), strict=True)
                ]
            )
            return stack(
                label("3 BYTES  ×  8 BITS", 23, MUTED),
                bit_grid(8),
                math(r"24 \text{ bits} = 3 \times 8 = 4 \times 6", 36),
                lower,
                indices,
                buff=0.32,
            )
        if key == "alphabet":
            table = stack(
                label(" 0–25    ABCDEFGHIJKLMNOPQRSTUVWXYZ", 27, BLUE, mono=True),
                label("26–51    abcdefghijklmnopqrstuvwxyz", 27, TEAL, mono=True),
                label("52–61    0123456789", 27, AMBER, mono=True),
                label("62–63    +/", 27, ROSE, mono=True),
                buff=0.2,
            )
            mapping = VGroup(
                *[
                    card(str(index), character, color, width=2.35)
                    for index, character, color in (
                        (18, "S", BLUE),
                        (18, "S", BLUE),
                        (29, "d", TEAL),
                        (45, "t", TEAL),
                    )
                ]
            ).arrange(RIGHT, buff=0.35)
            return stack(
                table,
                mapping,
                label("49 27 6d  →  SSdt", 32, TEAL, mono=True),
                buff=0.48,
            )
        if key == "equations":
            return stack(
                math(r"w = a\cdot 2^{16}+b\cdot 2^8+c", 42, TEAL),
                math(r"0\leq a,b,c < 256 \qquad 0\leq w < 2^{24}", 29, MUTED),
                math(
                    r"s_0 = (w \gg 18)\mathbin{\&}63 \qquad"
                    r" s_1 = (w \gg 12)\mathbin{\&}63",
                    34,
                ),
                math(
                    r"s_2 = (w \gg 6)\mathbin{\&}63 \qquad"
                    r" s_3 = w\mathbin{\&}63",
                    34,
                ),
                math(r"63=2^6-1=\texttt{00111111}_2", 32, AMBER),
                label("Six bits. One index. One alphabet character.", 25, BLUE),
                buff=0.4,
            )
        if key == "padding":
            rows = VGroup(
                *[
                    card(title, value, color, width=3.5)
                    for title, value, color in (
                        ("1 BYTE", "f → Zg==", BLUE),
                        ("2 BYTES", "fo → Zm8=", AMBER),
                        ("3 BYTES", "foo → Zm9v", TEAL),
                    )
                ]
            ).arrange(RIGHT, buff=0.35)
            return stack(
                rows,
                label("f:  011001  10|0000      Z  g  =  =", 28, BLUE, mono=True),
                label(
                    "fo: 011001  100110  1111|00      Z  m  8  =", 25, AMBER, mono=True
                ),
                math(r"L_{\text{Base64}}=4\left\lceil \frac{n}{3}\right\rceil", 40),
                label(
                    "Zero bits complete the symbol. '=' marks the missing bytes.",
                    24,
                    MUTED,
                ),
                label("48 bytes  →  64 symbols  →  no padding", 27, TEAL),
                buff=0.42,
            )
        if key in {"python", "csharp"}:
            if key == "python":
                source = "from base64 import b64encode\n\n" + region(
                    ROOT / "Python/Set1/Solution1_1.py", "library"
                )
                filename = "Python / Solution1_1.py"
            else:
                source = region(ROOT / "CSharp/Set1/Solution1_1.cs", "library")
                filename = "C# / Solution1_1.cs"
            panel = CodePanel(source, key, filename, height=2.6, font_size=36)
            return stack(
                panel,
                math(
                    r"\text{hex string} \to \text{bytes} \to \text{Base64 string}",
                    32,
                    TEAL,
                ),
                label("Strict hex input. Binary payload. ASCII output.", 28, MUTED),
                buff=0.6,
            )
        if key == "manual":
            return CodePanel(
                region(ROOT / "Python/Set1/Solution1_1.py", "manual"),
                "python",
                "Educational encoder  /  actual Python source",
                font_size=25,
                height=5.1,
            )
        if key == "tests":
            rows = stack(
                *[
                    label(f"{raw:8s} →  {encoded}", 27, color, mono=True)
                    for raw, encoded, color in (
                        ("empty", "empty", MUTED),
                        ("f", "Zg==", BLUE),
                        ("fo", "Zm8=", AMBER),
                        ("foo", "Zm9v", TEAL),
                        ("foobar", "Zm9vYmFy", TEAL),
                    )
                ],
                buff=0.16,
            )
            checklist = stack(
                label("✓ All 256 byte values", 27, TEAL),
                label("✓ Lengths 0 through 513", 27, TEAL),
                label("✓ Independent library comparison", 27, TEAL),
                label("✓ Malformed hex rejected", 27, TEAL),
                label("✓ No inserted line breaks", 27, TEAL),
                buff=0.32,
            )
            return VGroup(rows, checklist).arrange(RIGHT, buff=1.3)
        if key == "proof":
            panel = CodePanel(
                region(ROOT / "lean/Solution1_1.lean", "block"),
                "lean",
                "Lean 4  /  block_roundtrip",
                height=3.2,
                font_size=25,
            )
            return stack(
                panel,
                math(r"w=s_0\,2^{18}+s_1\,2^{12}+s_2\,2^6+s_3", 35, TEAL),
                label(
                    "Every valid byte triple. Bounds and short tails proved too.",
                    25,
                    BLUE,
                ),
                label(
                    "Model proof + full challenge vector; runtimes outside scope.",
                    21,
                    MUTED,
                ),
                buff=0.32,
            )
        raise KeyError(key)


class RenderSmoke(Scene):
    def construct(self):
        self.camera.background_color = BG
        panel = CodePanel(
            region(ROOT / "Python/Set1/Solution1_1.py", "manual"),
            "python",
            "Code + LaTeX rendering check",
            height=4.2,
        )
        content = stack(panel, math(r"3\times 8=4\times 6", 44, TEAL), buff=0.55)
        self.play(FadeIn(content), run_time=0.3)
        self.wait(0.7)


class Thumbnail1_1(Scene):
    def construct(self):
        self.camera.background_color = BG
        brand = label("CRYPTOPALS  /  01", 23, TEAL, mono=True)
        brand.to_corner(UP + LEFT, buff=0.55)
        title = (
            VGroup(
                label("HEX", 76, TEAL),
                label("\u2192", 68, AMBER),
                label("BASE64", 76, BLUE),
            )
            .arrange(RIGHT, buff=0.4)
            .move_to([0, 1.9, 0])
        )
        headline = label(PLAN.thumbnail["headline"], 28)
        headline.move_to([0, 0.75, 0])
        row = (
            VGroup(
                card("3 BYTES", "49 27 6d", TEAL, width=4.25),
                label("\u2192", 48, AMBER),
                card("4 SYMBOLS", "SSdt", BLUE, width=4.25),
            )
            .arrange(RIGHT, buff=0.4)
            .move_to([0, -0.65, 0])
        )
        footer = label("PYTHON  \u00b7  C#  \u00b7  LEAN 4", 27, MUTED)
        footer.move_to([0, -2.5, 0])
        self.add(brand, title, headline, row, footer)
        self.wait(0.1)


class Base64Reference1_1(Scene):
    def construct(self):
        self.camera.background_color = BG
        heading = label("BASE64 / COMPLETE REFERENCE", 32, TEAL, mono=True)
        heading.move_to([0, 3.1, 0])
        table = reference_table()
        fit(table, width=11.8, height=5.5).move_to([0, 0, 0])
        self.add(heading, table)
        self.wait(0.1)
