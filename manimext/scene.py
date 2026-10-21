"""Reusable timed scenes, source cards, and verified terminal panels."""

import os
from math import nextafter
from pathlib import Path
from textwrap import dedent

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
    RoundedRectangle,
    Scene,
    Transform,
    VGroup,
    config,
)

from manimext.executions import load_result
from manimext.theme import AMBER, BG, BLUE, MUTED, TEAL, CodePanel, fit, label


def stack(*items, buff=0.3):
    return VGroup(*items).arrange(DOWN, buff=buff)


def terminal(plan, language, command):
    result = load_result(plan, language)
    background = RoundedRectangle(
        width=11.6,
        height=1.15,
        corner_radius=0.12,
        fill_color="#080D18",
        fill_opacity=1,
        stroke_color="#334260",
        stroke_width=1,
    )
    prompt = fit(label("$ " + command, 20, BLUE, mono=True), width=9.2)
    prompt.move_to([-5.45 + prompt.width / 2, 0.34, 0])
    output = fit(label(result["stdout"], 32, AMBER, mono=True), width=10.9, height=0.46)
    output.move_to([-5.45 + output.width / 2, -0.16, 0])
    badge = label("VERIFIED / EXIT 0", 13, TEAL, mono=True)
    badge.move_to([4.6, 0.35, 0])
    return VGroup(background, prompt, output, badge)


class ScriptedScene(Scene):
    """Subclass with a plan and pages(key), or animate_<cue>(start)."""

    plan = None

    def construct(self):
        self.camera.background_color = BG
        plan = self.plan
        brand = label(
            plan.presentation.get("film_brand", plan.title), 19, TEAL, mono=True
        )
        brand.to_corner(UP + LEFT, buff=0.32)
        footer = label(plan.presentation.get("film_footer", plan.author), 16, MUTED)
        footer.to_edge(DOWN, buff=0.28)
        divider = Line([-6.2, 2.65, 0], [6.2, 2.65, 0], color="#273451", stroke_width=1)
        self.add(brand, footer, divider)
        only = os.environ.get("MANIMEXT_CUE")
        for cue in plan.cues:
            if only and cue.key != only:
                continue
            self.next_section(cue.key)
            start = self.time
            self.heading = fit(label(cue.title, 36), width=12.1, height=0.5)
            self.heading.move_to([0, 3.03, 0])
            self.play(FadeIn(self.heading), run_time=0.35)
            self.body = VGroup()
            handler = getattr(self, "animate_" + cue.key, None)
            if handler:
                handler(start)
            elif "steps" in plan.visuals.get(cue.key, {}):
                self.program(cue, start)
            else:
                for at, content in self.pages(cue.key):
                    self.until(start, at)
                    self.show(content)
            self.until(start, cue.duration - 0.4)
            self.play(FadeOut(VGroup(self.heading, self.body)), run_time=0.4)
            self.until(start, cue.duration)
            if self.time > start + cue.duration + 1 / config.frame_rate:
                raise ValueError(f"Animations overrun cue {cue.key}")

    def play(self, *animations, **kwargs):
        # Cairo rounds moving frames up, but cached clips advance by run_time.
        # Quantize once so cached and fresh timelines agree at either frame rate.
        if "run_time" in kwargs:
            frames = max(1, round(kwargs["run_time"] * config.frame_rate))
            kwargs["run_time"] = nextafter(frames / config.frame_rate, 0)
        return super().play(*animations, **kwargs)

    def wait(self, duration=1, **kwargs):
        # Frozen frames use floor(duration * fps); keep floating error above zero.
        frames = max(1, round(duration * config.frame_rate))
        return super().wait((frames + 0.0000001) / config.frame_rate, **kwargs)

    def until(self, start, when):
        frames = round((start + when - self.time) * config.frame_rate)
        if frames > 0:
            self.wait(frames / config.frame_rate)

    def show(self, content, *, drop=False):
        fit(content, width=11.8, height=4.65).move_to([0, 0.2, 0])
        self.play(FadeOut(self.body), run_time=0.25)
        if drop:
            self.drop(content)
        else:
            self.play(FadeIn(content, shift=UP * 0.15), run_time=0.55)
        self.body = content
        return content

    def drop(self, content):
        target = content.copy()
        content.rotate(10 * DEGREES, axis=RIGHT).rotate(-4 * DEGREES, axis=OUT)
        content.scale(0.96).shift(UP * 0.35 + LEFT * 0.08).set_opacity(0)
        self.play(Transform(content, target), run_time=0.75)

    def program(self, cue, start):
        settings = self.plan.visuals[cue.key]
        steps = settings["steps"]
        current = self.body
        for index, step in enumerate(steps):
            path = self.plan.root / step["source"]
            raw = path.read_text(encoding="utf-8").splitlines()
            name = step["region"]
            begin = next(
                i for i, line in enumerate(raw) if f"video:{name}:start" in line
            )
            end = next(i for i, line in enumerate(raw) if f"video:{name}:end" in line)
            lines = dedent("\n".join(raw[begin + 1 : end])).splitlines()
            while lines and not lines[-1].strip():
                lines.pop()
            following = (
                steps[index + 1]["at"]
                if index + 1 < len(steps)
                else settings["terminal_at"]
            )
            maximum = self.plan.visuals.get("entrance", {}).get("max_lines_per_page", 8)
            page_count = (len(lines) + maximum - 1) // maximum
            page_size = (len(lines) + page_count - 1) // page_count
            for page, first in enumerate(range(0, len(lines), page_size)):
                when = step["at"] + page * (following - step["at"]) / page_count
                self.until(start, when)
                listing = lines[first : first + page_size]
                panel = CodePanel(
                    "\n".join(listing),
                    settings["language"],
                    Path(step["source"]).name,
                    width=11.5,
                    height=3.55,
                    font_size=40,
                    first_line=begin + first + 2,
                )
                fit(panel, width=11.6, height=3.5).move_to([0, 0.55, 0])
                suffix = f" / {page + 1} of {page_count}" if page_count > 1 else ""
                caption = fit(label(step["caption"] + suffix, 20, MUTED), width=11.6)
                caption.move_to([0, 2.4, 0])
                count = len(panel.listing.code_lines)
                groups = (
                    [(1, count)]
                    if count <= 4
                    else [(1, count // 2), (count // 2 + 1, count)]
                )
                for a, b in groups:
                    panel.line_group(a, b).set_opacity(0)
                self.play(FadeOut(current), FadeIn(caption), run_time=0.2)
                self.drop(panel)
                current = VGroup(panel, caption)
                self.body = current
                for group_index, (a, b) in enumerate(groups):
                    if group_index:
                        self.until(
                            start, when + 0.48 * (following - step["at"]) / page_count
                        )
                    self.play(
                        panel.line_group(a, b).animate.set_opacity(1), run_time=0.55
                    )
        self.until(start, settings["terminal_at"])
        if settings.get("terminal", True):
            output = terminal(
                self.plan, settings["language"], settings["terminal_command"]
            )
            output.move_to([0, -1.7, 0])
            self.play(FadeIn(output, shift=UP * 0.2), run_time=0.6)
            self.body.add(output)
