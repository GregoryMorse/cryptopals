"""Generate kernel-checkable Lucas/Pratt certificates for Set 6 RSA factors.

The factorization hints below are discoveries, not trusted facts.  Lean checks
every predecessor product, every smaller prime, and every modular witness.
SymPy is used only to search for factors and witnesses while generating source.
"""

from __future__ import annotations

import argparse
from pathlib import Path

from sympy import factorint, isprime


Q = 31398202075621054360074876090066442089600752363182688065001718048663605085634607335936510324350502612130726013844079
Q_LARGE_FACTORS = (
    1175304628851019785132163951,
    1436645192047909774592241757085263435024473119044671611813932423,
)
Q_FACTORS = {2: 1, 250301: 1, 40460723: 1, 918075907241: 1,
             Q_LARGE_FACTORS[0]: 1, Q_LARGE_FACTORS[1]: 1}
# The optional historical OpenSSL P; the active certified P is proved separately
# in PrattPadding48P.lean using the already certified Q predecessor factors.
HISTORICAL_P = 34560074197842264993722563738711034496395820962512120888793686154464243765386287610495146152610096133528720893571317


def factors_of_predecessor(value: int) -> dict[int, int]:
    factors = Q_FACTORS if value == Q else factorint(value - 1, limit=1_000_000)
    if any(not isprime(factor) for factor in factors):
        raise RuntimeError(f"Unresolved predecessor factor for {value}: {factors}")
    product = 1
    for factor, power in factors.items():
        product *= factor**power
    if product != value - 1:
        raise RuntimeError(f"Incomplete predecessor factorization for {value}")
    return factors


def dependencies(root: int, cutoff: int) -> dict[int, dict[int, int]]:
    pending = [root]
    result: dict[int, dict[int, int]] = {}
    while pending:
        value = pending.pop()
        if value < cutoff or value in result:
            continue
        factors = factors_of_predecessor(value)
        result[value] = factors
        pending.extend(factors)
    return dict(sorted(result.items()))


def lucas_base(value: int, prime_factors: dict[int, int]) -> int:
    for base in range(2, 1000):
        if pow(base, value - 1, value) == 1 and all(
            pow(base, (value - 1) // factor, value) != 1
            for factor in prime_factors
        ):
            return base
    raise RuntimeError(f"No short Lucas base for {value}")


def render(root: int, cutoff: int) -> str:
    nodes = dependencies(root, cutoff)
    lines = [
        "import PrattField",
        "",
        "/-! Generated Lucas certificates. Run the generator to reproduce the",
        "    witness search; Lean checks every arithmetic claim in the kernel. -/",
        "namespace Cryptopals.PrattPadding48",
        "open Cryptopals.PrattField",
        "",
        "set_option maxRecDepth 100000 in",
        "set_option maxHeartbeats 0 in",
    ]
    for value, factors in nodes.items():
        base = lucas_base(value, factors)
        members = [factor for factor, power in factors.items() for _ in range(power)]
        names = [f"prime_{factor}" for factor in factors if factor >= cutoff]
        alternatives = " | ".join(["rfl"] * len(members))
        lines += [
            f"theorem prime_{value} : ({value} : Nat).Prime := by",
            f"  apply prime_of_lucas_factorization {value} {base} {members}",
            "  · decide +kernel",
            "  · intro q hq",
            "    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq",
            f"    rcases hq with {alternatives}",
            "    all_goals first",
        ]
        lines += [f"      | exact {name}" for name in names]
        lines += ["      | norm_num", "  · decide +kernel", "  · intro q hq",
                  "    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq",
                  f"    rcases hq with {alternatives}",
                  "    all_goals decide +kernel", ""]
    lines += ["end Cryptopals.PrattPadding48", ""]
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--factor", choices=("historical-p", "q"), default="q")
    parser.add_argument("--cutoff", type=int, default=1_000_000)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.output is None:
        args.output = Path("lean/PrattPadding48HistoricalP.lean" if args.factor == "historical-p"
                           else "lean/PrattPadding48Q.lean")
    args.output.write_text(render(HISTORICAL_P if args.factor == "historical-p" else Q, args.cutoff), encoding="utf-8")
    print(f"Wrote {args.output}")


if __name__ == "__main__":
    main()
