"""Check and render a cached deterministic Lucas certificate for P-256."""

from __future__ import annotations

import json
from math import isqrt, prod

from _common import ROOT, entrypoint


def power(base: int, exponent: int, modulus: int) -> int:
    result = 1
    while exponent:
        if exponent & 1:
            result = result * base % modulus
        base = base * base % modulus
        exponent >>= 1
    return result


def certificate() -> dict:
    data = json.loads(
        (ROOT / "data/research/go181/p256-field-primality.json").read_text(
            encoding="utf-8"
        )
    )
    nodes = {int(node["number"]): node for node in data["nodes"]}
    assert len(nodes) == len(data["nodes"]) == 9
    checked = set()

    def visit(n):
        if n in checked:
            return
        if n not in nodes:
            assert 2 <= n <= 1000000 and all(n % d for d in range(2, isqrt(n) + 1))
        else:
            node = nodes[n]
            factors = [int(q) for q in node["factors"]]
            assert prod(factors) == n - 1 and all(2 <= q < n for q in factors)
            for q in factors:
                visit(q)
            a = node["witness"]
            assert power(a, n - 1, n) == pow(a, n - 1, n) == 1
            for q in set(factors):
                assert power(a, (n - 1) // q, n) == pow(a, (n - 1) // q, n) != 1
        checked.add(n)

    p = 2**256 - 2**224 + 2**192 + 2**96 - 1
    assert int(data["modulus"]) == p
    visit(p)
    assert nodes.keys() <= checked
    return data


def render(data: dict) -> str:
    nodes = {int(node["number"]): node for node in data["nodes"]}
    text = (
        "import PrattField\nimport P256CarryFault\n\n"
        "set_option autoImplicit false\n\n"
        "/-! Cached complete recursive Lucas certificate for the actual "
        "P-256 modulus.\n"
        "Discovery software supplies no premise: the kernel checks all products,\n"
        "recursive prime factors and modular powers. -/\n"
        "namespace Cryptopals.P256FieldPrime\n\nopen PrattField\n\n"
    )
    for n, node in sorted(nodes.items()):
        factors = [int(q) for q in node["factors"]]
        text += (
            "set_option maxRecDepth 100000 in\nset_option maxHeartbeats 0 in\n"
            f"theorem prime_{n} : ({n} : Nat).Prime := by\n"
            f"  apply prime_of_lucas_factorization {n} {node['witness']}\n"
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
    p = int(data["modulus"])
    text += (
        "theorem field_prime : P256CarryFault.prime.Prime := by\n"
        f"  change ({p} : Nat).Prime\n  exact prime_{p}\n\n"
        "instance prime_fact : Fact P256CarryFault.prime.Prime := ⟨field_prime⟩\n\n"
        "theorem field_characteristic : CharP (ZMod P256CarryFault.prime) "
        "P256CarryFault.prime := inferInstance\n\n"
        "end Cryptopals.P256FieldPrime\n"
    )
    return text


def main() -> None:
    data = certificate()
    (ROOT / "lean/P256FieldPrime.lean").write_text(
        render(data), encoding="utf-8", newline="\n"
    )
    print("Generated nine kernel Lucas nodes for the actual P-256 prime")


if __name__ == "__main__":
    entrypoint(main)
