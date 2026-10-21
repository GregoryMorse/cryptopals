"""Regenerate/check small, kernel-checked SHA-256 fixture block certificates.

The host generator is untrusted: each emitted equality is proved again by
Lean's kernel with `decide +kernel`. The manifest records only completed
chunks; it does not imply that the entire timing stream is certified.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys

from _common import ROOT, tool_environment

sys.path.insert(0, str(ROOT))
from Python.Set5.sha256_manual import digest as sha256_manual  # noqa: E402

MANIFEST = ROOT / "docs/certificates/timing32_blocks.json"
LAKEFILE = ROOT / "lean/lakefile.toml"
SEEDS = {"noise": (b"Timing noise", 158_094), "attacker": (b"Timing attacker", 39_398)}
ENDPOINTS = {"noise": (0, 1, 158_093), "attacker": (0, 1, 39_397)}
CHUNK_SIZE = 32


def names(seed: str, start: int) -> tuple[str, str]:
    module = f"Timing32{seed.title()}Blocks{start:06d}"
    return module, f"Audit{module}"


def digest_block(seed: bytes, counter: int) -> bytes:
    source = b"Cryptopals fixture\0" + seed + counter.to_bytes(8, "big")
    manual = sha256_manual(source)
    if manual != hashlib.sha256(source).digest():
        raise AssertionError(f"Fixture SHA-256 routes disagree at counter {counter}")
    return manual


def render(seed_name: str, start: int, count: int) -> tuple[str, str]:
    seed, limit = SEEDS[seed_name]
    if count < 1 or start < 0 or start + count > limit:
        raise ValueError(
            f"Invalid {seed_name} block interval [{start}, {start + count})"
        )
    module, _ = names(seed_name, start)
    source = [
        "import Timing32FixtureEntropy",
        "",
        "/-! Generated fixture blocks; every equality uses kernel reduction. -/",
        "namespace Cryptopals.NoisyTiming",
        "open Cryptopals.FixedXor Cryptopals.SingleByteXor",
        "set_option maxRecDepth 100000",
        "set_option maxHeartbeats 0",
        "",
    ]
    audit = [f"import {module}", ""]
    block_values = []
    for counter in range(start, start + count):
        label = f"{seed_name}_block_{counter}"
        digest = digest_block(seed, counter)
        block_values.extend(digest)
        source.extend(
            [
                f"theorem {label} :",
                f'    fixtureHashBlock (ascii "{seed.decode("ascii")}") {counter} =',
                "      ["
                + ",\n       ".join(
                    ", ".join(f"0x{byte:02x}" for byte in digest[index : index + 8])
                    for index in range(0, 32, 8)
                )
                + "] := by",
                "  decide +kernel",
                "",
            ]
        )
        audit.append(f"#print axioms Cryptopals.NoisyTiming.{label}")
    segment_label = f"{seed_name}_segment_{start}_{count}"
    source.extend(
        [
            f"theorem {segment_label} :",
            f'    fixtureSegment (ascii "{seed.decode("ascii")}") {start} {count} =',
            "      ["
            + ",\n       ".join(
                ", ".join(f"0x{byte:02x}" for byte in block_values[index : index + 8])
                for index in range(0, len(block_values), 8)
            )
            + "] := by",
            f"  have indices : List.range {count} = ["
            + ", ".join(str(index) for index in range(count))
            + "] := by decide",
            "  simp [fixtureSegment, "
            + "indices, "
            + ", ".join(f"{seed_name}_block_{i}" for i in range(start, start + count))
            + "]",
            "",
        ]
    )
    audit.append(f"#print axioms Cryptopals.NoisyTiming.{segment_label}")
    source.extend(["end Cryptopals.NoisyTiming", ""])
    return "\n".join(source), "\n".join(audit) + "\n"


def extend(chunks: list[dict], seed_name: str, start: int, count: int) -> None:
    if seed_name not in SEEDS or count < 1 or start < 0:
        raise ValueError("Extension needs a known seed and positive block interval")
    if start + count > SEEDS[seed_name][1]:
        raise ValueError("Extension exceeds the consumed fixture stream")
    if any(start <= endpoint < start + count for endpoint in ENDPOINTS[seed_name]):
        raise ValueError("Endpoint blocks already have kernel certificates")
    for chunk in chunks:
        if chunk["seed"] == seed_name and (
            start < chunk["start"] + chunk["count"] and chunk["start"] < start + count
        ):
            raise ValueError("Extension overlaps an existing manifest chunk")
    additions = [
        {
            "seed": seed_name,
            "start": counter,
            "count": min(CHUNK_SIZE, start + count - counter),
        }
        for counter in range(start, start + count, CHUNK_SIZE)
    ]
    lake = LAKEFILE.read_text(encoding="utf-8")
    anchor = "defaultTargets = ["
    if lake.count(anchor) != 1:
        raise AssertionError("Cannot locate the single Lake default-target list")
    target_names = []
    stanzas = []
    for chunk in additions:
        module, audit = names(seed_name, chunk["start"])
        for name in (module, audit):
            if f"name = '{name}'" in lake or f'"{name}"' in lake:
                raise AssertionError(f"Lake target already registered: {name}")
        render(seed_name, chunk["start"], chunk["count"])
        target_names.extend((module, audit))
        stanzas.extend(
            [
                "",
                "[[lean_lib]]",
                f"name = '{module}'",
                "needs = ['Timing32FixtureEntropy']",
                "",
                "[[lean_lib]]",
                f"name = '{audit}'",
                f"needs = ['{module}']",
            ]
        )
    prefix = ", ".join(f'"{name}"' for name in target_names) + ", "
    lake = lake.replace(anchor, anchor + prefix, 1)
    lake = lake.rstrip() + "\n" + "\n".join(stanzas) + "\n"
    MANIFEST.write_text(
        json.dumps({"chunks": chunks + additions}, indent=2) + "\n", encoding="utf-8"
    )
    LAKEFILE.write_text(lake, encoding="utf-8")


def certify(chunks: list[dict], seed_name: str, start: int, count: int) -> None:
    from check_proof_coverage import lean_path

    selected = sorted(
        (
            chunk
            for chunk in chunks
            if chunk["seed"] == seed_name
            and start <= chunk["start"]
            and chunk["start"] + chunk["count"] <= start + count
        ),
        key=lambda chunk: chunk["start"],
    )
    cursor = start
    for chunk in selected:
        if chunk["start"] != cursor:
            raise ValueError("Certification interval is not fully in the manifest")
        cursor += chunk["count"]
    if count < 1 or cursor != start + count:
        raise ValueError("Certification interval is not fully in the manifest")
    lean_env = tool_environment()
    lean_env["LEAN_PATH"] = lean_path()
    lake_env = tool_environment()
    for chunk in selected:
        module, audit = names(seed_name, chunk["start"])
        print(f"Checking {module} at -M 2048", flush=True)
        direct = subprocess.run(
            ["lean", "-M", "2048", f"{module}.lean"],
            cwd=ROOT / "lean",
            env=lean_env,
            text=True,
            capture_output=True,
        )
        if direct.returncode:
            print(direct.stdout + direct.stderr, file=sys.stderr)
            raise SystemExit(direct.returncode)
        audited = subprocess.run(
            ["lake", "build", audit],
            cwd=ROOT / "lean",
            env=lake_env,
            text=True,
            capture_output=True,
        )
        output = audited.stdout + audited.stderr
        if audited.returncode:
            print(output, file=sys.stderr)
            raise SystemExit(audited.returncode)
        axiom_lines = [
            line for line in output.splitlines() if "depends on axioms:" in line
        ]
        if not axiom_lines:
            # Lake suppresses #print output when an audit target is cached.
            # Re-run the source so a resumed certificate still checks axioms.
            repeated = subprocess.run(
                ["lean", "-M", "2048", f"{audit}.lean"],
                cwd=ROOT / "lean",
                env=lean_env,
                text=True,
                capture_output=True,
            )
            output = repeated.stdout + repeated.stderr
            if repeated.returncode:
                print(output, file=sys.stderr)
                raise SystemExit(repeated.returncode)
            axiom_lines = [
                line for line in output.splitlines() if "depends on axioms:" in line
            ]
        if len(axiom_lines) != chunk["count"] + 1:
            raise AssertionError(f"Incomplete axiom output for {audit}")
        allowed = {"propext", "Classical.choice", "Quot.sound"}
        for line in axiom_lines:
            found = {
                part.strip()
                for part in line.split("depends on axioms: [", 1)[1]
                .split("]", 1)[0]
                .split(",")
            }
            if not found <= allowed:
                raise AssertionError(f"Nonfoundational axiom in {audit}: {line}")
        print(f"Certified {module}: {chunk['count']} blocks and segment", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--write", action="store_true", help="regenerate manifest chunks"
    )
    parser.add_argument(
        "--extend",
        nargs=3,
        metavar=("SEED", "START", "COUNT"),
        help="add a nonoverlapping stream interval in 32-block certificates",
    )
    parser.add_argument(
        "--certify",
        nargs=3,
        metavar=("SEED", "START", "COUNT"),
        help="kernel-check and axiom-audit a contiguous manifest interval",
    )
    options = parser.parse_args()
    chunks = json.loads(MANIFEST.read_text(encoding="utf-8"))["chunks"]
    if options.extend:
        if not options.write:
            parser.error("--extend requires --write")
        try:
            seed_name, start, count = options.extend
            extend(chunks, seed_name, int(start), int(count))
        except ValueError as error:
            parser.error(str(error))
        chunks = json.loads(MANIFEST.read_text(encoding="utf-8"))["chunks"]
    lake = LAKEFILE.read_text(encoding="utf-8")
    targets = lake.split("defaultTargets = [", 1)[1].split("]", 1)[0]
    intervals: dict[str, list[tuple[int, int]]] = {name: [] for name in SEEDS}
    certified = 0
    for chunk in chunks:
        seed_name, start, count = chunk["seed"], chunk["start"], chunk["count"]
        source, audit = render(seed_name, start, count)
        module, audit_module = names(seed_name, start)
        for name in (module, audit_module):
            if f"name = '{name}'" not in lake or f'"{name}"' not in targets:
                raise AssertionError(f"Unregistered timing fixture Lake target: {name}")
        for name, expected in ((module, source), (audit_module, audit)):
            path = ROOT / "lean" / f"{name}.lean"
            if options.write:
                path.write_text(expected, encoding="utf-8")
            elif not path.is_file() or path.read_text(encoding="utf-8") != expected:
                raise AssertionError(
                    f"Stale or absent timing fixture certificate: {path}"
                )
        intervals[seed_name].append((start, start + count))
        certified += count
    for seed_name, ranges in intervals.items():
        ordered = sorted(ranges)
        if any(
            left[1] > right[0]
            for left, right in zip(ordered, ordered[1:], strict=False)
        ):
            raise AssertionError(f"Overlapping {seed_name} block certificates")
    if options.certify:
        try:
            seed_name, start, count = options.certify
            certify(chunks, seed_name, int(start), int(count))
        except ValueError as error:
            parser.error(str(error))
    print(
        f"Timing 32: {certified}/197492 fixture blocks have manifest certificates"
        " (six additional endpoint blocks are pinned in FixtureEntropy)"
    )


if __name__ == "__main__":
    main()
