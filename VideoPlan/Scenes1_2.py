"""Challenge 2 film. Domain content stays next to its complete video plan."""

from manim import (
    RIGHT,
    UP,
    FadeIn,
    FadeOut,
    LaggedStart,
    Rectangle,
    Scene,
    SurroundingRectangle,
    Transform,
    VGroup,
)

from manimext.scene import ScriptedScene, stack
from manimext.theme import (
    AMBER,
    BG,
    BLUE,
    INK,
    MUTED,
    ROSE,
    TEAL,
    card,
    fit,
    label,
    math,
)
from Python.Set1.Solution1_2 import EXPECTED_HEX, LEFT_HEX, RIGHT_HEX
from VideoPlan.Examples1_2 import rotate_left
from VideoPlan.Video1_2 import PLAN


def equation(expression, note=None, *, color=TEAL, size=48):
    items = [math(expression, size=size, color=color)]
    if note:
        items.append(label(note, 28, MUTED))
    return stack(*items, buff=0.35)


def bullets(*lines):
    return stack(
        *(label(line, 33, TEAL if i == 0 else INK) for i, line in enumerate(lines)),
        buff=0.4,
    )


def hex_block(title, value, color):
    return stack(label(title, 23, MUTED), label(value, 32, color, mono=True), buff=0.15)


def bit_row(value, width=8, color=TEAL, colors=None):
    cells = []
    for i, bit in enumerate(f"{value:0{width}b}"):
        ink = colors[i] if colors else color
        rect = Rectangle(
            width=0.64,
            height=0.78,
            stroke_color=ink,
            stroke_width=1.5,
            fill_color=ink,
            fill_opacity=0.08,
        )
        cells.append(VGroup(rect, label(bit, 43, ink, mono=True)))
    return VGroup(*cells).arrange(RIGHT, buff=0.075)


def truth_table(operator):
    rows = []
    functions = {
        "XOR": lambda a, b: a ^ b,
        "AND": lambda a, b: a & b,
        "OR": lambda a, b: a | b,
    }
    color = {"XOR": TEAL, "AND": BLUE, "OR": AMBER}[operator]
    heading = VGroup(
        *(
            label(text, 29, MUTED).move_to([x, 0, 0])
            for x, text in ((-2.2, "a"), (0, "b"), (2.2, operator))
        )
    )
    for a, b in ((0, 0), (0, 1), (1, 0), (1, 1)):
        rows.append(
            VGroup(
                *(
                    label(str(value), 47, color, mono=True).move_to([x, 0, 0])
                    for x, value in (
                        (-2.2, a),
                        (0, b),
                        (2.2, functions[operator](a, b)),
                    )
                )
            )
        )
    formula = {
        "XOR": r"a\oplus b=(a+b)\bmod 2",
        "AND": r"a\land b=ab",
        "OR": r"a\lor b=a+b-ab",
    }[operator]
    table = stack(heading, *rows, math(formula, 42, color), buff=0.27)
    table.rows = rows
    return table


class Challenge1_2(ScriptedScene):
    plan = PLAN

    def pages(self, key):
        if key == "intro":
            return [
                (
                    1,
                    stack(
                        label("XOR", 96, TEAL),
                        equation(r"a\oplus k\oplus k=a", size=58),
                    ),
                ),
                (
                    13,
                    stack(
                        equation(r"\mathtt{1c}\oplus\mathtt{68}=\mathtt{74}", size=56),
                        equation(
                            r"\mathtt{74}\oplus\mathtt{68}=\mathtt{1c}", color=AMBER
                        ),
                    ),
                ),
            ]
        if key == "contract":
            return [
                (
                    1,
                    stack(
                        hex_block("LEFT / 18 BYTES", LEFT_HEX, TEAL),
                        hex_block("RIGHT / 18 BYTES", RIGHT_HEX, BLUE),
                        hex_block("EXPECTED / 18 BYTES", EXPECTED_HEX, AMBER),
                        buff=0.36,
                    ),
                ),
                (
                    14,
                    stack(
                        equation(
                            r"\text{hex}\to\text{bytes}\oplus\text{bytes}\to\text{hex}"
                        ),
                        bullets(
                            "Same length in. Same length out.",
                            "Empty + empty is valid.",
                            "Unequal lengths raise an error.",
                        ),
                        label(PLAN.links["problem"], 24, BLUE, mono=True),
                        buff=0.35,
                    ),
                ),
            ]
        if key == "logic":
            return [
                (1, truth_table("AND")),
                (13, truth_table("OR")),
                (
                    26,
                    stack(
                        label("&     |     ^     ~", 60, TEAL, mono=True),
                        label("AND      OR      XOR      NOT", 29, MUTED, mono=True),
                        math(r"\neg 0=1\qquad\neg 1=0", 48, AMBER),
                        label("Wedge: AND. Circled plus: XOR.", 31, BLUE),
                        buff=0.45,
                    ),
                ),
            ]
        if key == "tests":
            return [
                (
                    1,
                    bullets(
                        "The official vector is the beginning.",
                        "Empty buffers / malformed hex",
                        "Unequal lengths in both directions",
                    ),
                ),
                (
                    12,
                    stack(
                        label("256 × 256 = 65,536", 55, TEAL),
                        label("Every possible pair of byte values", 34, MUTED),
                    ),
                ),
                (
                    22,
                    bullets(
                        "Properties across many buffer lengths",
                        "Same length / symmetry / cancellation",
                        "Both inputs remain unchanged",
                        "Tests exercise code. Proofs establish model properties.",
                    ),
                ),
            ]
        if key == "bitops":
            return [
                (
                    1,
                    stack(
                        label("p = 2     mask = 0100", 35, MUTED, mono=True),
                        equation(r"x\mathbin{|}(1\ll p)", "Set:   1010 → 1110"),
                        equation(
                            r"x\mathbin{\&}\mathord{\sim}(1\ll p)",
                            "Clear: 1010 → 1010",
                            color=BLUE,
                        ),
                    ),
                ),
                (
                    15,
                    stack(
                        equation(r"x\oplus(1\ll p)", "Flip:  1010 → 1110"),
                        equation(
                            r"(x\gg p)\mathbin{\&}1",
                            "Inspect: the selected bit is 0",
                            color=AMBER,
                        ),
                    ),
                ),
                (
                    27,
                    stack(
                        math(r"x\land 0=0\qquad x\land x=x", 48, BLUE),
                        label("A zero test: x == 0", 38, TEAL, mono=True),
                        label(
                            "Bit positions start at the right, from zero.", 29, MUTED
                        ),
                    ),
                ),
            ]
        if key == "signed":
            return [
                (
                    1,
                    stack(
                        label("PYTHON / UNBOUNDED INTEGERS", 26, MUTED),
                        label("~5 == -6", 53, ROSE, mono=True),
                        math(r"\mathord{\sim}x=-x-1", 48, BLUE),
                        label("(~5) & 255 == 250", 40, TEAL, mono=True),
                        label("8-bit negation: (~x + 1) & 255", 31, AMBER, mono=True),
                    ),
                ),
                (
                    15,
                    stack(
                        label("RIGHT SHIFT / SIGN MATTERS", 28, MUTED),
                        label("Python:   -3 >> 1 == -2", 36, TEAL, mono=True),
                        label("C# int:   -3 >> 1 == -2", 36, BLUE, mono=True),
                        label("C# uint:  0x80000000u >> 1", 32, AMBER, mono=True),
                        label("          == 0x40000000u", 32, AMBER, mono=True),
                        label("C# int shift counts use the low 5 bits.", 28, MUTED),
                    ),
                ),
                (
                    28,
                    stack(
                        label("COMPARE VALUES DIRECTLY", 30, TEAL),
                        label("int.MaxValue > -1  // true", 36, BLUE, mono=True),
                        label("unchecked(int.MaxValue - (-1))", 32, ROSE, mono=True),
                        label("== int.MinValue  // negative!", 32, ROSE, mono=True),
                        label("Signed subtraction can overflow.", 32, MUTED),
                    ),
                ),
            ]
        if key == "complexity":
            return [
                (
                    1,
                    stack(
                        math(
                            r"n\text{ byte pairs}\longrightarrow n\text{ result bytes}",
                            47,
                            TEAL,
                        ),
                        math(r"T(n)=O(n)\qquad S_{\text{result}}(n)=O(n)", 45, BLUE),
                        label("Constant extra bookkeeping", 30, MUTED),
                    ),
                ),
                (
                    15,
                    bullets(
                        "Declare the cost model.",
                        "Bounded word: constant size",
                        "Growing Python integer: growing work",
                        "CPU timing requires measurement.",
                    ),
                ),
            ]
        if key == "security":
            return [
                (
                    1,
                    stack(
                        equation(r"C=P\oplus K", "A known mask is easy to undo."),
                        equation(r"C\oplus K=P", color=AMBER),
                    ),
                ),
                (
                    12,
                    stack(
                        math(
                            r"C_1\oplus C_2=(P_1\oplus K)\oplus(P_2\oplus K)", 42, BLUE
                        ),
                        math(r"C_1\oplus C_2=P_1\oplus P_2", 54, ROSE),
                        label("Reusing a mask exposes structure.", 34, MUTED),
                        label("Next: search a single-byte key.", 31, TEAL),
                    ),
                ),
            ]
        if key == "outro":
            return [
                (
                    1,
                    stack(
                        label("DECODE  →  XOR  →  ENCODE", 43, TEAL, mono=True),
                        label(EXPECTED_HEX, 31, AMBER, mono=True),
                        label("Python  ·  C#  ·  Lean 4", 33, BLUE),
                        label("Source, proof and references below", 28, MUTED),
                        label(
                            "Previous: Hex to Base64  /  Next: Single-byte XOR", 26, INK
                        ),
                    ),
                ),
            ]
        raise KeyError(key)

    def animate_truth(self, start):
        table = self.show(truth_table("XOR"))
        for when, row in zip(
            PLAN.visuals["truth"]["highlight_at"], table.rows, strict=True
        ):
            self.until(start, when)
            border = SurroundingRectangle(
                row,
                color=AMBER,
                buff=0.11,
                fill_color=AMBER,
                fill_opacity=0.09,
                stroke_width=2,
            )
            self.play(FadeIn(border), run_time=0.3)
            self.wait(1.5)
            self.play(FadeOut(border), run_time=0.3)

    def animate_byte(self, start):
        left, right, result = (
            bit_row(0x1C),
            bit_row(0x68, color=BLUE),
            bit_row(0x74, color=AMBER),
        )
        grid = stack(
            label("0x1c", 28, TEAL, mono=True),
            left,
            label("0x68", 28, BLUE, mono=True),
            right,
            label("XOR", 24, MUTED),
            result,
            buff=0.16,
        )
        for cell in result:
            cell[1].set_opacity(0)
            cell[0].set_stroke(opacity=0.2)
        self.show(grid)
        for i, when in enumerate(PLAN.visuals["byte"]["reveal_at"]):
            self.until(start, when)
            border = SurroundingRectangle(
                VGroup(left[i], right[i]), color=AMBER, buff=0.06, stroke_width=2
            )
            self.play(
                FadeIn(border),
                result[i][1].animate.set_opacity(1),
                result[i][0].animate.set_stroke(opacity=1),
                run_time=0.5,
            )
            self.wait(0.7)
            self.play(FadeOut(border), run_time=0.3)
        self.until(start, 40)
        self.show(
            stack(
                bit_row(0x74, color=AMBER),
                equation(r"0111\,0100_2=\mathtt{0x74}=116", size=46),
                label("ASCII: lowercase t", 42, BLUE),
            )
        )

    def animate_vector(self, start):
        left, right = bytes.fromhex(LEFT_HEX), bytes.fromhex(RIGHT_HEX)
        output = bytes.fromhex(EXPECTED_HEX)
        for page, when in enumerate(PLAN.visuals["vector"]["page_at"]):
            self.until(start, when)
            columns, results = [], []
            for i in range(page * 6, page * 6 + 6):
                result = label(f"{output[i]:02x}", 47, AMBER, mono=True)
                result.set_opacity(0)
                char = chr(output[i]) if output[i] != 32 else "space"
                column = stack(
                    label(f"BYTE {i:02d}", 20, MUTED, mono=True),
                    label(f"{left[i]:02x}", 45, TEAL, mono=True),
                    label("⊕", 33, MUTED),
                    label(f"{right[i]:02x}", 45, BLUE, mono=True),
                    label("=", 31, MUTED),
                    result,
                    label(char, 25, MUTED, mono=True),
                    buff=0.16,
                )
                columns.append(column)
                results.append(result)
            grid = VGroup(*columns).arrange(RIGHT, buff=0.65, aligned_edge=UP)
            self.show(grid)
            self.play(
                LaggedStart(
                    *(r.animate.set_opacity(1) for r in results), lag_ratio=0.22
                ),
                run_time=2,
            )
        self.until(start, 35)
        self.show(
            stack(
                label(EXPECTED_HEX, 32, AMBER, mono=True),
                label("the kid don't play", 48, BLUE, mono=True),
                label("18 bytes. Text is only one interpretation.", 29, MUTED),
            )
        )

    def animate_algebra(self, start):
        self.show(
            stack(
                math(r"a\oplus b=b\oplus a", 46, TEAL),
                math(r"(a\oplus b)\oplus c=a\oplus(b\oplus c)", 43, BLUE),
                math(r"a\oplus 0=a\qquad a\oplus a=0", 45, AMBER),
                buff=0.45,
            )
        )
        self.until(start, 15)
        formula = math(r"(a\oplus k)\oplus k", 65, TEAL)
        self.show(stack(formula, label("Apply the same mask twice.", 33, MUTED)))
        for when, expression in (
            (21, r"a\oplus(k\oplus k)"),
            (26, r"a\oplus 0"),
            (31, r"a"),
        ):
            self.until(start, when)
            target = math(expression, 65, TEAL).move_to(formula)
            self.play(Transform(formula, target), run_time=0.9)

    def animate_shifts(self, start):
        row = bit_row(13)
        content = stack(
            label("13 = 00001101", 31, MUTED, mono=True),
            row,
            math(r"13\ll 2=13\cdot 2^2=52", 47, TEAL),
            buff=0.4,
        )
        self.show(content)
        self.until(start, 9)
        self.play(Transform(row, bit_row(52).move_to(row)), run_time=1.2)
        self.until(start, 18)
        row2 = bit_row(13, color=BLUE)
        self.show(
            stack(
                row2,
                math(r"13\gg 2=\left\lfloor13/2^2\right\rfloor=3", 47, BLUE),
                label("Remainder: 13 & 3 == 1", 33, AMBER, mono=True),
                buff=0.4,
            )
        )
        self.until(start, 24)
        self.play(Transform(row2, bit_row(3, color=BLUE).move_to(row2)), run_time=1.2)
        self.until(start, 32)
        self.show(
            stack(
                math(r"x\ll n=x\,2^n\qquad x\gg n=\lfloor x/2^n\rfloor", 43, TEAL),
                label("Nonnegative values / no discarded high bits", 30, MUTED),
                label("Fixed-width shifts may discard bits.", 33, ROSE),
            )
        )

    def animate_masks(self, start):
        self.show(
            stack(
                math(r"M_n=2^n-1", 55, TEAL),
                bit_row(7, color=AMBER),
                math(r"x\mathbin{\&}M_n=x\bmod 2^n\quad(x\ge0)", 46, BLUE),
            )
        )
        self.until(start, 12)
        colors = [MUTED, MUTED, TEAL, TEAL, TEAL, MUTED, MUTED, MUTED]
        self.show(
            stack(
                bit_row(182, colors=colors),
                label("LSB offset p = 3    width n = 3", 31, MUTED, mono=True),
                math(r"(x\gg p)\mathbin{\&}(2^n-1)", 53, TEAL),
                label("10110110  →  110  →  6", 39, AMBER, mono=True),
            )
        )
        self.until(start, 27)
        self.show(
            stack(
                math(r"\bigl(x\mathbin{\&}((2^n-1)\ll p)\bigr)\gg p", 45, BLUE),
                label("Mask the aligned field first: same result.", 31, MUTED),
                label("If offset q starts from the MSB:", 29, MUTED),
                math(r"p=w-q-n", 48, AMBER),
                label(
                    "High n bits: (x >> (w - n)) & ((1 << n) - 1)", 26, TEAL, mono=True
                ),
            )
        )

    def animate_rotation(self, start):
        source = bit_row(0x96, colors=[ROSE] * 3 + [TEAL] * 5)
        self.show(
            stack(
                source,
                label("8-bit rotate left by 3", 36, MUTED),
                math(
                    r"\operatorname{rol}_w(x,r)=((x\ll r)\lor(x\gg(w-r)))\bmod 2^w",
                    39,
                    BLUE,
                ),
            )
        )
        self.until(start, 8)
        target = bit_row(rotate_left(0x96, 3), colors=[TEAL] * 5 + [ROSE] * 3).move_to(
            source
        )
        self.play(Transform(source, target), run_time=1.2)
        self.until(start, 14)
        self.show(
            stack(
                label("10010110  →  10110100", 42, TEAL, mono=True),
                math(
                    r"\operatorname{ror}_w(x,r)=((x\gg r)\lor(x\ll(w-r)))\bmod 2^w",
                    39,
                    BLUE,
                ),
                label("r = count % width   /   width is in bits", 29, MUTED, mono=True),
                label("Rotate by 0 or by the full width: identity", 31, AMBER),
            )
        )
        cue = next(c for c in PLAN.cues if c.key == "rotation")
        self.program(cue, start)

    def animate_arithmetic(self, start):
        self.show(
            stack(
                math(r"s=a\oplus b\qquad c=a\land b", 53, TEAL),
                math(r"a+b=s+2c\qquad(a,b\in\{0,1\})", 45, BLUE),
                label("Sum bit + carry bit", 34, MUTED),
            )
        )
        self.until(start, 12)
        a, b = 7, 1
        formula = label("0111 + 0001", 53, TEAL, mono=True)
        self.show(
            stack(
                formula,
                label("sum = a ^ b     carry = (a & b) << 1", 29, MUTED, mono=True),
            )
        )
        for when in (17, 22, 27, 31):
            self.until(start, when)
            a, b = a ^ b, (a & b) << 1
            target = label(f"{a:04b} + {b:04b}", 53, TEAL, mono=True).move_to(formula)
            self.play(Transform(formula, target), run_time=0.7)
        self.until(start, 35)
        self.show(
            stack(
                math(r"a\land b=0\Longrightarrow a\lor b=a\oplus b=a+b", 43, TEAL),
                label("Unsigned carry: a + b >= 2**w", 32, BLUE, mono=True),
                label("Unsigned borrow: a < b", 32, AMBER, mono=True),
                label("Signed overflow is a separate condition.", 30, MUTED),
            )
        )


class Thumbnail1_2(Scene):
    def construct(self):
        self.camera.background_color = BG
        title = label("XOR.", 115, TEAL).move_to([0, 2.28, 0])
        subtitle = label("THEN UNDO IT.", 68, INK).move_to([0, 1.15, 0])
        identities = math(r"a\oplus k\oplus k=a", 74, BLUE).move_to([0, 0.05, 0])
        example = VGroup(
            card("LEFT", "1c", TEAL),
            label("⊕", 55, MUTED),
            card("MASK", "68", BLUE),
            label("=", 55, MUTED),
            card("RESULT", "74", AMBER),
        ).arrange(RIGHT, buff=0.18)
        fit(example, width=11.6, height=1.15).move_to([0, -1.2, 0])
        badge = stack(
            label("CRYPTOPALS 02", 24, MUTED),
            label("PYTHON / C# / LEAN 4", 22, MUTED),
            buff=0.15,
        )
        badge.move_to([0, -2.56, 0])
        self.add(title, subtitle, identities, example, badge)
