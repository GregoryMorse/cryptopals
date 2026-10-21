"""Register generated RC4 L2 certificates as serialized Lake libraries."""

from __future__ import annotations

import tomllib

from _common import ROOT, entrypoint


def main() -> None:
    lake = ROOT / "lean/lakefile.toml"
    raw = lake.read_bytes()
    newline = "\r\n" if b"\r\n" in raw else "\n"
    content = raw.decode("utf-8")
    libraries = [
        "RC4L2Core",
        *(f"RC4L2Z16Chunk{block:02X}" for block in range(32)),
        "RC4L2Z16",
        "AuditSet7RC4L2Z16",
        *(f"RC4L2Z32Chunk{block:02X}" for block in range(32)),
        "RC4L2Z32",
        "AuditSet7RC4L2Z32",
    ]
    registered = {item["name"] for item in tomllib.loads(content)["lean_lib"]}
    if all(name in registered for name in libraries):
        print(f"All {len(libraries)} RC4 L2 libraries are registered")
        return
    if any(name in registered for name in libraries):
        raise RuntimeError("Partial RC4 L2 Lake registration; inspect before retrying")
    for name in libraries:
        if not (ROOT / "lean" / f"{name}.lean").is_file():
            raise RuntimeError(f"Generate {name}.lean before registration")

    anchor = '"AuditSet7RC4ScoreMomentKeyspace"]'
    lines = content.splitlines(keepends=True)
    target_index = next(
        i for i, line in enumerate(lines) if line.startswith("defaultTargets = [")
    )
    if lines[target_index].count(anchor) != 1:
        raise RuntimeError("Expected final default-target anchor once")
    defaults = (
        '"AuditSet7RC4ScoreMomentKeyspace", "RC4L2Z16", '
        '"AuditSet7RC4L2Z16", "RC4L2Z32", "AuditSet7RC4L2Z32"]'
    )
    lines[target_index] = lines[target_index].replace(anchor, defaults, 1)
    content = "".join(lines)
    previous = "AuditSet7RC4ScoreMomentKeyspace"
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
    print(f"Registered {len(libraries)} serialized RC4 L2 libraries")


if __name__ == "__main__":
    entrypoint(main)
