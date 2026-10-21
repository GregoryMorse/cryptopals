"""Script, studio, and metadata share one dependency-free timeline."""

import hashlib
import importlib.util
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class Cue:
    key: str
    title: str
    duration: float
    narration: str
    direction: str


@dataclass(frozen=True)
class VideoPlan:
    episode: str
    title: str
    author: str
    scene: str
    source_file: str
    description: str
    tags: tuple[str, ...]
    links: dict[str, str]
    thumbnail: dict
    pronunciation: dict[str, str]
    publication: dict
    cues: tuple[Cue, ...]
    recording: dict = field(default_factory=dict)
    visuals: dict = field(default_factory=dict)

    workspace: str = field(default_factory=lambda: str(Path.cwd().resolve()))
    artifact_stem: str = ""
    programs: dict = field(default_factory=dict)
    presentation: dict = field(default_factory=dict)

    @property
    def root(self) -> Path:
        return Path(self.workspace).resolve()

    @property
    def output_stem(self) -> str:
        return self.artifact_stem or "YouTube" + self.episode.replace(".", "_")

    @property
    def artifacts(self) -> dict[str, str]:
        return {
            "video": self.output_stem + ".mp4",
            "captions": self.output_stem + ".en.srt",
            "thumbnail_source": self.output_stem + "-thumbnail.png",
            "thumbnail": "thumbnail.png",
        }

    def __post_init__(self):
        for value in (self.episode, self.output_stem):
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", value):
                raise ValueError("Episode and artifact names must be safe filenames")
        if not self.cues or any(cue.duration <= 0 for cue in self.cues):
            raise ValueError("Every cue needs a positive duration")
        if len({cue.key for cue in self.cues}) != len(self.cues):
            raise ValueError("Cue keys must be unique")

    @property
    def duration(self) -> float:
        return sum(cue.duration for cue in self.cues)

    def timeline(self) -> list[dict]:
        start = 0.0
        result = []
        for cue in self.cues:
            result.append({**asdict(cue), "start": start, "end": start + cue.duration})
            start += cue.duration
        return result

    def metadata(self) -> dict:
        return {
            **asdict(self),
            "duration": self.duration,
            "artifacts": self.artifacts,
            "cues": self.timeline(),
            "youtube_description": self.youtube_description(),
        }

    def youtube_description(self) -> str:
        chapters = "\n".join(
            f"{int(cue['start']) // 60:02d}:{int(cue['start']) % 60:02d} {cue['title']}"
            for cue in self.timeline()
        )
        return f"{self.description}\n\nChapters\n{chapters}"

    def script(self) -> str:
        rows = [
            f"# {self.title}",
            "",
            "Planned narration; this is not a transcript.",
            "",
        ]
        for cue in self.timeline():
            rows.extend(
                [
                    f"## {cue['start']:.0f}s — {cue['title']}",
                    "",
                    cue["narration"],
                    "",
                    f"Visual: {cue['direction']}",
                    "",
                ]
            )
        return "\n".join(rows)


# Compatibility for project helpers; the reusable renderer uses plan.root.
ROOT = Path.cwd().resolve()


def load_plan(identifier: str) -> VideoPlan:
    """Load an explicit plan file or a project-local set.challenge shorthand."""
    if re.fullmatch(r"[1-9][0-9]*\.[1-9][0-9]*", identifier):
        path = ROOT / "VideoPlan" / ("Video" + identifier.replace(".", "_") + ".py")
    else:
        path = Path(identifier).expanduser().resolve()
    if path.suffix != ".py" or not path.is_file():
        raise FileNotFoundError(f"Video plan not found: {path}")
    name = "_manimext_plan_" + hashlib.sha256(str(path).encode()).hexdigest()[:16]
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    if not isinstance(getattr(module, "PLAN", None), VideoPlan):
        raise ValueError(f"{path} must define PLAN as a VideoPlan")
    return module.PLAN
