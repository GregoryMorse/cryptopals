"""Code panels and LaTeX styling, isolated from upstream's source."""

from manim import (
    DOWN,
    RIGHT,
    UP,
    Code,
    MathTex,
    RoundedRectangle,
    SurroundingRectangle,
    Text,
    TexTemplate,
    VGroup,
)
from pygments.style import Style
from pygments.token import Comment, Generic, Keyword, Name, Number, Operator, String
from pygments.token import Text as TokenText

BG = "#0B1020"
PANEL = "#121B2E"
INK = "#EEF2FA"
MUTED = "#8C9AB5"
TEAL = "#55D6BE"
AMBER = "#F6C177"
BLUE = "#9CCAFB"
ROSE = "#EB6F92"
MONO = "Cascadia Mono"
SANS = "Segoe UI"


class FilmStyle(Style):
    background_color = PANEL
    line_number_color = MUTED
    styles = {
        TokenText: INK,
        Comment: "italic " + MUTED,
        Keyword: ROSE,
        Name: INK,
        Name.Function: TEAL,
        Name.Builtin: BLUE,
        Name.Class: BLUE,
        String: AMBER,
        Number: AMBER,
        Operator: BLUE,
        Generic: INK,
    }


def label(text: str, size=28, color=INK, mono=False):
    return Text(
        text,
        font=MONO if mono else SANS,
        font_size=size,
        color=color,
        disable_ligatures=True,
    )


def fit(obj, width=11.5, height=5.0):
    factor = min(1, width / max(obj.width, 0.001), height / max(obj.height, 0.001))
    return obj.scale(factor)


def math(expression: str, size=38, color=INK):
    template = TexTemplate()
    template.preamble = (
        r"\usepackage[english]{babel}"
        "\n"
        r"\usepackage{amsmath}"
        "\n"
        r"\usepackage{amssymb}"
    )
    return MathTex(expression, tex_template=template, font_size=size, color=color)


class CodePanel(VGroup):
    def __init__(
        self,
        source: str,
        language: str,
        filename: str,
        width=11.5,
        height=4.7,
        font_size=26,
        first_line=1,
        **kwargs,
    ):
        super().__init__(**kwargs)
        self.listing = Code(
            code_string=source,
            language=language,
            formatter_style=FilmStyle,
            tab_width=4,
            add_line_numbers=True,
            line_numbers_from=first_line,
            background="rectangle",
            paragraph_config={
                "font": MONO,
                "font_size": font_size,
                "disable_ligatures": True,
            },
            background_config={
                "fill_color": PANEL,
                "fill_opacity": 1,
                "stroke_color": "#273451",
                "stroke_width": 1,
                "corner_radius": 0.12,
                "buff": 0.3,
            },
        )
        fit(self.listing, width=width, height=height - 0.45)
        heading = label(filename, size=20, color=TEAL, mono=True)
        heading.next_to(self.listing, UP, buff=0.16).align_to(
            self.listing, direction=[-1, 0, 0]
        )
        shadow = (
            RoundedRectangle(
                width=self.listing.width,
                height=self.listing.height,
                corner_radius=0.12,
                stroke_width=0,
                fill_color="#000000",
                fill_opacity=0.25,
            )
            .move_to(self.listing)
            .shift(DOWN * 0.05 + RIGHT * 0.04)
        )
        self.add(shadow, heading, self.listing)

    def line_group(self, first, last):
        code = VGroup(*self.listing.code_lines[first - 1 : last])
        numbers = getattr(self.listing, "line_numbers", None)
        if numbers is not None:
            code.add(*numbers[first - 1 : last])
        return code

    def highlight(self, first: int, last: int | None = None):
        lines = VGroup(*self.listing.code_lines[first - 1 : (last or first)])
        return SurroundingRectangle(
            lines,
            color=TEAL,
            buff=0.08,
            fill_color=TEAL,
            fill_opacity=0.08,
            stroke_width=1.5,
        )


def card(title, body, color=TEAL, width=3.55):
    heading = label(title, 22, color)
    text = label(body, 25, mono=True)
    content = VGroup(heading, text).arrange(DOWN, buff=0.2)
    rect = RoundedRectangle(
        width=width,
        height=1.45,
        corner_radius=0.15,
        fill_color=PANEL,
        fill_opacity=1,
        stroke_color="#273451",
        stroke_width=1,
    )
    fit(content, width=width - 0.35, height=1.1)
    return VGroup(rect, content)
