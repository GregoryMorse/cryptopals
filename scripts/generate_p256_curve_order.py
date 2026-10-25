"""Generate exact mathematical certificates from the pinned curve parameters."""
# Generated Lean statements retain their literal certificate layout.
# ruff: noqa: E501

from __future__ import annotations

import json
import re
import sys
from math import isqrt, prod

from _common import ROOT, entrypoint

sys.path.insert(0, str(ROOT))
from generate_p256_field_prime import power  # noqa: E402

from Python.Set8 import jacobian_batch as jacobian  # noqa: E402


def parameters() -> dict[str, int]:
    source = (ROOT / "data/research/go181/p256_amd64.go").read_text(encoding="utf8")
    result = {
        name: int(raw, int(radix))
        for name, raw, radix in re.findall(
            r'p256\.(P|N|B|Gx|Gy), _ = new\(big.Int\).SetString\("([0-9a-f]+)", (10|16)\)',
            source,
        )
    }
    assert len(result) == 5
    assert (
        result["Gy"] ** 2 - result["Gx"] ** 3 + 3 * result["Gx"] - result["B"]
    ) % result["P"] == 0
    return result


def certificate() -> dict:
    data = json.loads(
        (ROOT / "data/research/go181/p256-order-primality.json").read_text()
    )
    nodes = {int(node["number"]): node for node in data["nodes"]}
    checked = set()

    def visit(n: int) -> None:
        if n in checked:
            return
        if n not in nodes:
            assert 2 <= n <= 1_000_000
            assert all(n % d for d in range(2, isqrt(n) + 1))
        else:
            row = nodes[n]
            factors = [int(q) for q in row["factors"]]
            assert prod(factors) == n - 1 and all(2 <= q < n for q in factors)
            for q in factors:
                visit(q)
            a = row["witness"]
            assert power(a, n - 1, n) == pow(a, n - 1, n) == 1
            for q in set(factors):
                assert power(a, (n - 1) // q, n) == pow(a, (n - 1) // q, n) != 1
        checked.add(n)

    assert int(data["order"]) == parameters()["N"]
    visit(int(data["order"]))
    assert nodes.keys() <= checked and len(nodes) == 10
    return data


def render_prime(data: dict) -> str:
    nodes = {int(row["number"]): row for row in data["nodes"]}
    text = """import P256CurveParameters

set_option autoImplicit false

/-! Complete cached Lucas certificate for the scalar order. Discovery
software is untrusted; all recursive factors and powers are kernel checked. -/
namespace Cryptopals.P256OrderPrime

open PrattField

"""
    for n, row in sorted(nodes.items()):
        factors = [int(q) for q in row["factors"]]
        text += (
            "set_option maxRecDepth 100000 in\nset_option maxHeartbeats 0 in\n"
            f"theorem prime_{n} : ({n} : Nat).Prime := by\n"
            f"  apply prime_of_lucas_factorization {n} {row['witness']}\n"
            f"    [{', '.join(map(str, factors))}]\n"
            "  · decide\n  · intro q hq\n"
            "    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq\n"
            "    rcases hq with " + " | ".join("rfl" for _ in factors) + "\n"
            "    all_goals first\n"
        )
        text += "".join(
            f"      | exact prime_{q}\n" for q in sorted(set(factors)) if q in nodes
        )
        text += (
            "      | norm_num\n  · decide +kernel\n  · intro q hq\n"
            "    simp only [List.mem_cons, List.not_mem_nil, or_false] at hq\n"
            "    rcases hq with " + " | ".join("rfl" for _ in factors) + "\n"
            "    all_goals decide +kernel\n\n"
        )
    n = int(data["order"])
    text += (
        f"theorem order_prime : P256CurveParameters.order.Prime := prime_{n}\n\n"
        "end Cryptopals.P256OrderPrime\n"
    )
    return text


def generator_trace() -> dict:
    params = parameters()
    current = jacobian.JacobianPoint()
    states = [[0, 1, 0]]
    base = (params["Gx"], params["Gy"])
    chunks = params["N"].to_bytes(32, "big")
    prefix = 0
    prefixes = [0]
    for byte in chunks:
        for position in range(7, -1, -1):
            current = jacobian.double(current, params["P"], -3)
            if byte >> position & 1:
                current = jacobian.add_fixed(current, base, params["P"], -3)
        states.append([current.x, current.y, current.z])
        prefix = 256 * prefix + byte
        prefixes.append(prefix)
    assert prefix == params["N"] and states[-1] == [0, 1, 0]
    return dict(
        parameters={k: str(v) for k, v in params.items()},
        bytes=list(chunks),
        prefixes=list(map(str, prefixes)),
        points=[[str(v) for v in row] for row in states],
    )


def render_trace(data: dict) -> str:
    text = """import P256CurveParameters
import IntegerJacobianScalar

set_option autoImplicit false
set_option maxRecDepth 8192
set_option maxHeartbeats 0

/-! Thirty-two small exact binary blocks. Each raw equality is computed
by the kernel; abstract group refinement composes the entire generator
period without evaluating large group scalar expressions. -/
namespace Cryptopals.P256GeneratorOrder

open P256CurveParameters
open P256CarryFault (prime)
open JacobianGroupArithmetic

"""
    for i, point in enumerate(data["points"]):
        text += f"def point{i:02} : IntegerJacobianArithmetic.Point := ⟨{', '.join(point)}⟩\n"
    text += """
theorem initial_represents : Represents (-3 : Field) (coefficient : Field)
    (JacobianBatchDecode.importPoint prime point00) (0 • generator) := by
  simp [Represents, JacobianBatchDecode.importPoint, point00, SchoofProjective.affine,
    AffinePointArithmetic.encode_zero]

theorem run_generator (count scalar : Nat) (point : IntegerJacobianArithmetic.Point) (coefficientValue : Nat)
    (scalarBound : scalar < 2 ^ count) (valid : IntegerJacobianArithmetic.Canonical prime point)
    (represents : Represents (-3 : Field) (coefficient : Field)
      (JacobianBatchDecode.importPoint prime point) (coefficientValue • generator)) :
    Represents (-3 : Field) (coefficient : Field)
      (JacobianBatchDecode.importPoint prime (IntegerJacobianScalar.run prime (-3)
        (AffineCanonicalCoordinates.pointCoordinates prime generator) count scalar point))
      ((2 ^ count * coefficientValue + scalar) • generator) := by
  have complete := IntegerJacobianScalar.run_group prime (-3) (coefficient : Int)
  rw [Int.cast_neg, Int.cast_ofNat, Int.cast_natCast] at complete
  exact complete generator count scalar point coefficientValue (P256FieldPrimitives.two_nonzero (F := Field))
    scalarBound valid represents

"""
    for i, byte in enumerate(data["bytes"], 1):
        text += f"""theorem block{i:02} : IntegerJacobianScalar.run prime (-3) (some (generatorX, generatorY)) 8 {byte} point{i - 1:02} = point{i:02} := by
  apply SchoofProjective.Point.ext <;> decide +kernel

theorem prefix{i:02} : Represents (-3 : Field) (coefficient : Field)
    (JacobianBatchDecode.importPoint prime point{i:02}) ({data["prefixes"][i]} • generator) := by
  have result := run_generator 8 {byte}
    point{i - 1:02} {data["prefixes"][i - 1]} (by decide) (by unfold IntegerJacobianArithmetic.Canonical; decide)
    {("initial_represents" if i == 1 else f"prefix{i - 1:02}")}
  rw [generator_coordinates, block{i:02}] at result
  have coefficientIdentity : 2 ^ 8 * {data["prefixes"][i - 1]} + {byte} = {data["prefixes"][i]} := by decide
  simpa only [coefficientIdentity] using result

"""
    text += """theorem generator_period : order • generator = 0 := by
  have represented := prefix32
  apply (JacobianRepresentedDomain.infinity_iff_zero (-3) (coefficient : Field)
    (JacobianBatchDecode.importPoint prime point32) (order • generator) represented).1
  rfl

end Cryptopals.P256GeneratorOrder
"""
    # This import is needed by the generic two-nonzero and infinity lemmas.
    return text.replace(
        "import IntegerJacobianScalar\n",
        "import IntegerJacobianScalar\nimport P256ScalarGroupPrimitives\n",
    )


def main() -> None:
    prime_data, trace = certificate(), generator_trace()
    (ROOT / "lean/P256OrderPrime.lean").write_text(
        render_prime(prime_data), encoding="utf8", newline="\n"
    )
    (ROOT / "lean/P256GeneratorOrder.lean").write_text(
        render_trace(trace), encoding="utf8", newline="\n"
    )
    (ROOT / "data/research/go181/p256-generator-order.json").write_text(
        json.dumps(trace, indent=2) + "\n", encoding="utf8", newline="\n"
    )
    print("Generated ten Lucas nodes and 32 exact generator blocks")


if __name__ == "__main__":
    entrypoint(main)
