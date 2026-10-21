"""Regenerate/check small, kernel-checked SHA-256 fixture block certificates.

The host generator is untrusted: each emitted equality is proved again by
Lean's kernel with `decide +kernel`. The manifest records only completed
chunks; it does not imply that the entire timing stream is certified.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys

from _common import ROOT

sys.path.insert(0, str(ROOT))
from Python.Set5.sha256_manual import digest as sha256_manual  # noqa: E402

MANIFEST = ROOT / "docs/certificates/timing32_blocks.json"
SEEDS = {"noise": (b"Timing noise", 158_094), "attacker": (b"Timing attacker", 39_398)}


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


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--write", action="store_true", help="regenerate manifest chunks"
    )
    options = parser.parse_args()
    chunks = json.loads(MANIFEST.read_text(encoding="utf-8"))["chunks"]
    intervals: dict[str, list[tuple[int, int]]] = {name: [] for name in SEEDS}
    certified = 0
    for chunk in chunks:
        seed_name, start, count = chunk["seed"], chunk["start"], chunk["count"]
        source, audit = render(seed_name, start, count)
        module, audit_module = names(seed_name, start)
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
    print(
        f"Timing 32: {certified}/197492 fixture blocks have manifest certificates"
        " (six additional endpoint blocks are pinned in FixtureEntropy)"
    )


if __name__ == "__main__":
    main()
