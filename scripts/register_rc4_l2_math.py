"""Register the five hand-written RC4 L2 bridge modules after the finite certificates."""

from __future__ import annotations

import tomllib

from _common import ROOT, entrypoint


def main() -> None:
    lake = ROOT / "lean/lakefile.toml"
    raw = lake.read_bytes()
    newline = "\r\n" if b"\r\n" in raw else "\n"
    content = raw.decode("utf-8")
    libraries = (
        "RC4L2Math",
        "RC4L2Bridge",
        "RC4L2Variance",
        "RC4L2VarianceBridge",
        "AuditSet7RC4L2Math",
    )
    registered = {item["name"] for item in tomllib.loads(content)["lean_lib"]}
    if all(name in registered for name in libraries):
        print("RC4 L2 math libraries are registered")
        return
    if any(name in registered for name in libraries):
        raise RuntimeError("Partial RC4 L2 math registration; inspect before retrying")
    for name in libraries:
        if not (ROOT / "lean" / f"{name}.lean").is_file():
            raise RuntimeError(f"Missing {name}.lean")

    anchor = '"AuditSet7RC4L2Z32"]'
    lines = content.splitlines(keepends=True)
    index = next(i for i, line in enumerate(lines) if line.startswith("defaultTargets = ["))
    if lines[index].count(anchor) != 1:
        raise RuntimeError("Expected default target anchor once")
    lines[index] = lines[index].replace(
        anchor, '"AuditSet7RC4L2Z32", "AuditSet7RC4L2Math"]', 1
    )
    content = "".join(lines)
    previous = "AuditSet7RC4L2Z32"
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
    lake.write_bytes(content.encode("utf-8"))
    print("Registered five serialized RC4 L2 math libraries")


if __name__ == "__main__":
    entrypoint(main)
