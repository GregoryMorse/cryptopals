"""Audit the authors' published 2^45-key RC4 single-byte count table.

The published table is empirical evidence, not an exact census of all 2^128
keys. This script checks its bytes, layout, totals, and observed z16/z32
mode margins, then reports a conditional Hoeffding confidence calculation.
"""

import argparse
import hashlib
import sys
from fractions import Fraction
from math import isqrt
from pathlib import Path

from _common import ROOT

SOURCE_URL = "https://www.isg.rhul.ac.uk/tls/RC4_keystream_dist_2_45.txt"
SOURCE_SHA256 = "017d5d4f68bb65bdeaf39e8a27b08aaf70d539bab76f2c2051ec5089e98defbd"
DERIVED_SHA256 = "de08d923f9b049a0f5a14fb1889c35dcff9d681989d9a4f7327c6598cbe6c9f9"
SAMPLES = 1 << 45
POSITIONS = (15, 31)  # published table is zero-indexed: z16 and z32


def load_counts(path: Path) -> dict[int, tuple[int, ...]]:
    raw = path.read_bytes()
    actual_hash = hashlib.sha256(raw).hexdigest()
    if actual_hash != SOURCE_SHA256:
        raise ValueError(f"Published RC4 table SHA-256 mismatch: {actual_hash}")
    rows = {position: [None] * 256 for position in POSITIONS}
    seen = set()
    for line in raw.decode("ascii").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("%"):
            continue
        fields = stripped.split()
        if len(fields) != 3:
            raise ValueError(f"Malformed RC4 count row: {stripped!r}")
        position, value, count = map(int, fields)
        if not (0 <= position < 256 and 0 <= value < 256 and count >= 0):
            raise ValueError(f"Out-of-range RC4 count row: {stripped!r}")
        if (position, value) in seen:
            raise ValueError(f"Duplicate RC4 count row: {stripped!r}")
        seen.add((position, value))
        if position in rows:
            rows[position][value] = count
    if len(seen) != 256 * 256:
        raise ValueError(f"Expected 65,536 rows, found {len(seen)}")
    for position, counts in rows.items():
        if any(count is None for count in counts) or sum(counts) != SAMPLES:
            raise ValueError(f"Incomplete or unnormalized position {position}")
    return {position: tuple(counts) for position, counts in rows.items()}


def load_derived_counts(path: Path) -> dict[int, tuple[int, ...]]:
    """Read the compact, hash-pinned extract available in clean checkouts."""
    raw = path.read_bytes()
    actual_hash = hashlib.sha256(raw).hexdigest()
    if actual_hash != DERIVED_SHA256:
        raise ValueError(f"Derived RC4 table SHA-256 mismatch: {actual_hash}")
    lines = raw.decode("ascii").splitlines()
    expected_header = (
        f"# Source: {SOURCE_URL}",
        f"# SHA-256: {SOURCE_SHA256}",
        f"# Samples per position: {SAMPLES}",
        "# Zero-indexed position, byte value, observed count",
    )
    if tuple(lines[:4]) != expected_header:
        raise ValueError("Derived RC4 source header mismatch")
    rows = {position: [None] * 256 for position in POSITIONS}
    for line in lines[4:]:
        fields = line.split("\t")
        if len(fields) != 3:
            raise ValueError(f"Malformed derived RC4 row: {line!r}")
        position, value, count = map(int, fields)
        if position not in rows or not 0 <= value < 256 or count < 0:
            raise ValueError(f"Out-of-range derived RC4 row: {line!r}")
        if rows[position][value] is not None:
            raise ValueError(f"Duplicate derived RC4 row: {line!r}")
        rows[position][value] = count
    for position, counts in rows.items():
        if any(count is None for count in counts) or sum(counts) != SAMPLES:
            raise ValueError(f"Incomplete derived position {position}")
    return {position: tuple(counts) for position, counts in rows.items()}


def ceiling_sqrt(number: int) -> int:
    root = isqrt(number)
    return root if root * root == number else root + 1


def report(rows: dict[int, tuple[int, ...]]) -> tuple[int, int, Fraction]:
    # For 512 two-sided bin events, 1024 exp(-2*n*epsilon^2) <= 2^-130
    # follows from n*epsilon^2 >= 70 and exp(-1) < 1/2.
    radius_count = ceiling_sqrt(70 * SAMPLES)
    assert radius_count * radius_count >= 70 * SAMPLES
    print(f"source: {SOURCE_URL}")
    print(f"SHA-256: {SOURCE_SHA256}")
    print(f"samples per position: {SAMPLES}")
    print(f"conservative 512-bin radius: {radius_count}/{SAMPLES}")
    print("bin-tail union: at most 2^-130 under independent uniform-key draws")
    smallest_lower_margin = None
    for position in POSITIONS:
        counts = rows[position]
        mode = max(range(256), key=counts.__getitem__)
        rival = max((value for value in range(256) if value != mode),
                    key=counts.__getitem__)
        observed_margin = counts[mode] - counts[rival]
        lower_margin = observed_margin - 2 * radius_count
        if lower_margin <= 0:
            raise ValueError(f"Position {position} does not certify a positive mode gap")
        print(f"z{position + 1}: mode=0x{mode:02x}, rival=0x{rival:02x}, "
              f"observed count margin={observed_margin}, "
              f"confidence lower margin={lower_margin}/{SAMPLES}")
        # The two XOR-paired bins alone give a Hellinger separation. On the
        # same 512-bin accuracy event, p(mode)-p(mode xor d) >= lower_margin/N
        # for every d != 0, and both probabilities are <= (max_count+r)/N.
        # Hence 1-A(d) >= lower_margin^2/(4*N*(max_count+r)). This exact
        # rational number is a conditional, conservative affinity bound; it
        # is not an unconditional statement about the fixed RC4 keyspace.
        affinity_gap = Fraction(lower_margin**2,
                                4 * SAMPLES * (counts[mode] + radius_count))
        ideal_samples = (141 * affinity_gap.denominator
                         + affinity_gap.numerator - 1) // affinity_gap.numerator
        joint_samples = (142 * affinity_gap.denominator
                         + affinity_gap.numerator - 1) // affinity_gap.numerator
        print(f"z{position + 1}: conditional 1-affinity >= {affinity_gap} "
              f"({float(affinity_gap):.12g}); ideal known-law dyadic budget "
              f"<= {ideal_samples} samples/position at 128 bits, "
              f"<= {joint_samples} at 129 bits")
        # If the published row q is used as a fixed scoring reference, the
        # wrong/true square-root likelihood moment under the actual p is
        # bounded by A(q, d) plus a calibration-error term. The mode/rival
        # pair bounds 1-A(q,d), while the exact worst XOR L1 distance bounds
        # the error using sqrt(q_shift/q)-1 <= |q_shift-q|/(2*q_min).
        worst_l1 = max(
            sum(abs(counts[value] - counts[value ^ delta])
                for value in range(256))
            for delta in range(1, 256)
        )
        minimum_count = min(counts)
        reference_likelihood_gap = (
            Fraction(observed_margin**2, 4 * SAMPLES * counts[mode])
            - Fraction(radius_count * worst_l1,
                       2 * SAMPLES * minimum_count)
        )
        if reference_likelihood_gap <= 0:
            raise ValueError(f"z{position + 1} fixed-reference bound is not positive")
        fixed_budget = (142 * reference_likelihood_gap.denominator
                        + reference_likelihood_gap.numerator - 1)
        fixed_budget //= reference_likelihood_gap.numerator
        print(f"z{position + 1}: fixed-reference worst XOR L1={worst_l1}, "
              f"minimum bin={minimum_count}, conditional robust moment "
              f"gap >= {reference_likelihood_gap} "
              f"({float(reference_likelihood_gap):.12g}); "
              f"129-bit diagnostic budget <= {fixed_budget}")
        smallest_lower_margin = min(smallest_lower_margin or lower_margin, lower_margin)
    gap = Fraction(smallest_lower_margin, SAMPLES)
    print(f"common conditional mode gap: {gap} ({float(gap):.12g})")
    # total_failure_sample_budget itself splits wrong certification and
    # exhaustion. The 128-bit count matches the hosts' current guard; the
    # 129-bit count reserves allowance for a hypothetical predeclared,
    # independently sampled reference experiment. Neither number makes
    # this already-published fixed table an unconditional keyspace theorem.
    sys.path.insert(0, str(ROOT))
    from Python.Set7.Solution7_56 import total_failure_sample_budget

    attack_samples = total_failure_sample_budget(30, minimum_gap=gap,
                                                  security_bits=128)
    print(f"128-bit conditional attack samples per alignment: {attack_samples}")
    print(f"128-bit conditional 17-run query count: {17 * attack_samples}")
    joint_samples = total_failure_sample_budget(30, minimum_gap=gap,
                                                security_bits=129)
    print(f"129-bit attack allocation with reference uncertainty: "
          f"{joint_samples} samples per alignment")
    return radius_count, smallest_lower_margin, gap


def write_derived(path: Path, rows: dict[int, tuple[int, ...]]) -> None:
    header = (f"# Source: {SOURCE_URL}\n"
              f"# SHA-256: {SOURCE_SHA256}\n"
              f"# Samples per position: {SAMPLES}\n"
              "# Zero-indexed position, byte value, observed count\n")
    body = "".join(f"{position}\t{value}\t{rows[position][value]}\n"
                   for position in POSITIONS for value in range(256))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(header + body, encoding="utf-8", newline="\n")


def write_lean(path: Path, rows: dict[int, tuple[int, ...]]) -> None:
    chunks = [
        "import Mathlib.Data.Fin.Basic\n",
        "import Mathlib.Data.Fintype.Basic\n",
        "import Mathlib.Algebra.BigOperators.Group.Finset.Basic\n",
        "\n",
        "set_option maxRecDepth 4096\n",
        "\n",
        "/-! Published, empirical RC4 counts at z16 and z32. These concrete\n",
        "    arithmetic certificates do not prove that the data is an exact census\n",
        "    of the uniform 128-bit-key RC4 population. -/\n",
        "namespace Cryptopals.RC4ReferenceCounts\n\n",
        f"-- Source: {SOURCE_URL}\n",
        f"-- SHA-256: {SOURCE_SHA256}\n",
        f"def sampleCount : Nat := {SAMPLES}\n",
        f"def radiusCount : Nat := {ceiling_sqrt(70 * SAMPLES)}\n",
    ]
    for position in POSITIONS:
        name = f"z{position + 1}Count"
        chunks.append(f"\ndef {name}Chunks : Array (Array Nat) := #[\n")
        counts = rows[position]
        for start in range(0, 256, 16):
            chunk = ", ".join(str(value) for value in counts[start:start + 16])
            chunks.append(f"  #[{chunk}]{',' if start < 240 else ''}\n")
        chunks.append("]\n")
        chunks.append(f"def {name} (value : Fin 256) : Nat :=\n")
        chunks.append(f"  ({name}Chunks[value.val / 16]!).getD (value.val % 16) 0\n")
        chunks.append(f"\ntheorem {name}_size : {name}Chunks.size = 16 := by decide\n")
        chunks.append(f"theorem {name}_total :\n")
        chunks.append(f"    (∑ value : Fin 256, {name} value) = sampleCount := by decide\n")
        mode = max(range(256), key=counts.__getitem__)
        margin = counts[mode] - max(counts[value] for value in range(256) if value != mode)
        chunks.append(f"theorem {name}_mode_margin :\n")
        chunks.append(f"    ∀ value : Fin 256, value ≠ {mode} →\n")
        chunks.append(f"      {name} value + {margin} ≤ {name} {mode} := by decide\n")
    chunks.append("\nend Cryptopals.RC4ReferenceCounts\n")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(chunks), encoding="utf-8", newline="\n")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", nargs="?",
                        type=Path, default=ROOT / "outputs/rc4_keystream_dist_2_45.txt")
    parser.add_argument("--write-derived", type=Path)
    parser.add_argument("--write-lean", type=Path)
    args = parser.parse_args()
    rows = load_counts(args.source)
    report(rows)
    if args.write_derived:
        write_derived(args.write_derived, rows)
    if args.write_lean:
        write_lean(args.write_lean, rows)


if __name__ == "__main__":
    main()
