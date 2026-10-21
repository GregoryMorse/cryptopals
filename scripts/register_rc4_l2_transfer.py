"""Register the conditional RC4 squared-distance transfer and axiom audit."""

from __future__ import annotations

import tomllib

from _common import ROOT, entrypoint


def main() -> None:
    lake = ROOT / "lean/lakefile.toml"
    raw = lake.read_bytes()
    newline = "\r\n" if b"\r\n" in raw else "\n"
    content = raw.decode("utf-8")
    libraries = ("RC4L2Transfer", "AuditSet7RC4L2Transfer")
    for name in libraries:
        if not (ROOT / "lean" / f"{name}.lean").is_file():
            raise RuntimeError(f"Missing {name}.lean")

    parsed = tomllib.loads(content)
    targets = parsed["defaultTargets"]
    registered = {item["name"] for item in parsed["lean_lib"]}
    if any(name in targets for name in libraries) and not all(
        name in targets for name in libraries
    ):
        raise RuntimeError("Partial RC4 L2 transfer default targets")
    if any(name in registered for name in libraries) and not all(
        name in registered for name in libraries
    ):
        raise RuntimeError("Partial RC4 L2 transfer library registration")

    if not all(name in targets for name in libraries):
        lines = content.splitlines(keepends=True)
        index = next(i for i, line in enumerate(lines) if line.startswith("defaultTargets = ["))
        anchor = '"AuditSet7RC4L2Concrete"]'
        if lines[index].count(anchor) != 1:
            raise RuntimeError("Expected concrete-audit target anchor once")
        lines[index] = lines[index].replace(
            anchor,
            '"AuditSet7RC4L2Concrete", "RC4L2Transfer", '
            '"AuditSet7RC4L2Transfer"]',
            1,
        )
        content = "".join(lines)

    if not all(name in registered for name in libraries):
        previous = "AuditSet7RC4L2Concrete"
        sections = []
        for name in libraries:
            sections.append(
                "[[lean_lib]]\n"
                f'name = "{name}"\n'
                "roots = []\n"
                f'globs = ["{name}"]\n'
                'weakLeanArgs = ["-M", "2048"]\n'
                f'needs = ["{previous}"]\n'
            )
            previous = name
        content += ("\n" + "\n".join(sections)).replace("\n", newline)

    tomllib.loads(content)
    if content.encode("utf-8") != raw:
        lake.write_bytes(content.encode("utf-8"))
    print("RC4 L2 transfer and axiom audit are registered")


if __name__ == "__main__":
    entrypoint(main)
