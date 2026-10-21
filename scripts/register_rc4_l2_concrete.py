"""Register the empirical RC4 L2 interior proof and its exact arithmetic audit."""

from __future__ import annotations

import tomllib

from _common import ROOT, entrypoint


def main() -> None:
    lake = ROOT / "lean/lakefile.toml"
    raw = lake.read_bytes()
    newline = "\r\n" if b"\r\n" in raw else "\n"
    content = raw.decode("utf-8")
    libraries = (
        "RC4L2Numeric",
        "AuditSet7RC4L2Numeric",
        "RC4L2Concrete",
        "AuditSet7RC4L2Concrete",
    )
    registered = {item["name"] for item in tomllib.loads(content)["lean_lib"]}
    if all(name in registered for name in libraries):
        print("RC4 empirical interior libraries are registered")
        return
    if any(name in registered for name in libraries):
        raise RuntimeError("Partial RC4 empirical interior registration")
    for name in libraries:
        if not (ROOT / "lean" / f"{name}.lean").is_file():
            raise RuntimeError(f"Missing {name}.lean")

    anchor = '"AuditSet7RC4L2Math"]'
    lines = content.splitlines(keepends=True)
    index = next(i for i, line in enumerate(lines) if line.startswith("defaultTargets = ["))
    if lines[index].count(anchor) != 1:
        raise RuntimeError("Expected default target anchor once")
    lines[index] = lines[index].replace(
        anchor,
        '"AuditSet7RC4L2Math", "AuditSet7RC4L2Numeric", '
        '"AuditSet7RC4L2Concrete"]',
        1,
    )
    content = "".join(lines)
    previous = "AuditSet7RC4L2Math"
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
    print("Registered four serialized RC4 empirical interior libraries")


if __name__ == "__main__":
    entrypoint(main)
