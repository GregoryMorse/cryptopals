"""Package the exact RC4 host proof closure without credentials or artifacts."""

from __future__ import annotations

import json
import re
import tarfile
import tomllib
from datetime import UTC, datetime

from _common import ROOT, entrypoint
from build_lean_serial import dependency_order
from check_curve_order59_remote import TOOLCHAIN, digest, focused_configuration
from check_rc4_moment_proofs import AUDITS, HOST_AUDITS


def parallel_configuration(source: str) -> tuple[str, dict[str, list[str]]]:
    """Relax only certificate scheduling, behind the 32-slot compiler wrapper.

    All source imports, roots, globs, Lean arguments and non-scheduling
    requirements remain intact. Every closure module is an explicit target.
    The ordinary local configuration retains its conservative ordering.
    """
    original = tomllib.loads(source)
    header, *blocks = re.split(r"(?m)^\[\[lean_lib\]\][ \t]*$", source)
    removed = {}
    result = []
    chunk = re.compile(r"RC4L[12]Z(?:16|32)Chunk[0-9A-F]{2}")
    for block in blocks:
        entry = tomllib.loads("[[lean_lib]]" + block)["lean_lib"][0]
        name = entry["name"]
        if chunk.fullmatch(name):
            scheduling = [
                target
                for target in entry.get("needs", [])
                if chunk.fullmatch(target) or target == "AuditSet7RC4L2Z16"
            ]
            if scheduling:
                removed[name] = scheduling
                remaining = [
                    target for target in entry["needs"] if target not in scheduling
                ]
                block = re.sub(
                    r"(?m)^needs\s*=.*$",
                    "needs = " + json.dumps(remaining),
                    block,
                )
        result.append("[[lean_lib]]" + block)
    focused = header + "".join(result)
    expected = tomllib.loads(source)
    for entry in expected["lean_lib"]:
        if entry["name"] in removed:
            entry["needs"] = [
                target
                for target in entry["needs"]
                if target not in removed[entry["name"]]
            ]
    assert tomllib.loads(focused) == expected
    assert original["defaultTargets"] == expected["defaultTargets"]
    return focused, removed


def main() -> None:
    audits = [*AUDITS, *HOST_AUDITS]
    modules, _ = dependency_order(audits)
    names = [f"lean/{name.replace('.', '/')}.lean" for name in modules]
    names.extend(
        [
            "lean/lakefile.toml",
            "lean/lake-manifest.json",
            "lean/lean-toolchain",
            "scripts/check_curve_order59_remote.py",
            "scripts/rc4_host_remote_proofs.py",
        ]
    )
    files = {name: digest(ROOT / name) for name in sorted(set(names))}
    assert (ROOT / "lean/lean-toolchain").read_text().strip() == TOOLCHAIN
    expected, imports = [], []
    for name in audits:
        source = (ROOT / "lean" / f"{name}.lean").read_text(encoding="utf-8")
        expected.extend(re.findall(r"^#print axioms (\S+)$", source, re.M))
        imports.extend(re.findall(r"^import (\S+)$", source, re.M))
    assert expected and len(expected) == len(set(expected))
    declared = []
    for name in dict.fromkeys(imports):
        source = (ROOT / "lean" / f"{name}.lean").read_text(encoding="utf-8")
        declared.extend(
            f"Cryptopals.{name}.{theorem}"
            for theorem in re.findall(r"^theorem (\w+)", source, re.M)
        )
    assert len(declared) == len(set(declared))
    assert set(expected) == set(declared), "Public theorem/audit coverage differs"
    snapshot = {
        "createdAtUtc": datetime.now(UTC).isoformat(),
        "toolchain": TOOLCHAIN,
        "modules": modules,
        "audits": audits,
        "files": files,
        "expected": expected,
        "imports": list(dict.fromkeys(imports)),
    }
    folder = (
        ROOT
        / "outputs/research/rc4-host56"
        / datetime.now(UTC).strftime("remote-%Y%m%dT%H%M%SZ")
    )
    folder.mkdir(parents=True, exist_ok=False)
    focused = folder / "lakefile.rc4-host56.toml"
    configuration, relaxed = parallel_configuration(
        focused_configuration(
            (ROOT / "lean/lakefile.toml").read_text(encoding="utf-8"), modules, audits
        )
    )
    for name, scheduling in relaxed.items():
        source_imports = re.findall(
            r"^import (\S+)$",
            (ROOT / "lean" / f"{name}.lean").read_text(encoding="utf-8"),
            re.M,
        )
        assert not set(scheduling) & set(source_imports), name
    snapshot["relaxedCertificateScheduling"] = relaxed
    focused.write_text(configuration, encoding="utf-8")
    combined = folder / "RC4Host56CombinedAudit.lean"
    combined.write_text(
        "".join(f"import {name}\n" for name in snapshot["imports"])
        + "\n"
        + "".join(f"#print axioms {name}\n" for name in expected),
        encoding="utf-8",
    )
    snapshot["generatedFiles"] = {
        "lean/RC4Host56CombinedAudit.lean": digest(combined),
        "lean/lakefile.rc4-host56.toml": digest(focused),
    }
    manifest = folder / "rc4-host56-snapshot.json"
    manifest.write_text(json.dumps(snapshot, indent=2) + "\n", encoding="utf-8")
    archive = folder / "snapshot.tar.gz"
    with tarfile.open(archive, "w:gz") as bundle:
        for name in files:
            path = ROOT / name
            assert path.resolve().is_relative_to(ROOT.resolve()), name
            assert path.is_file() and not path.is_symlink(), name
            bundle.add(path, arcname=name, recursive=False)
        bundle.add(combined, arcname="lean/RC4Host56CombinedAudit.lean")
        bundle.add(focused, arcname="lean/lakefile.rc4-host56.toml")
        bundle.add(manifest, arcname=manifest.name)
    print(
        json.dumps(
            {
                "archive": str(archive),
                "archiveSha256": digest(archive),
                "directory": folder.name,
                "files": len(files),
                "modules": len(modules),
                "endpoints": len(expected),
            }
        )
    )


if __name__ == "__main__":
    entrypoint(main)
