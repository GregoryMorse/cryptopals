"""Challenge 58: Pollard kangaroo and a partial confinement attack."""

from dataclasses import dataclass
from functools import lru_cache
from itertools import count
from math import prod

from Python.Set8.number_theory import (
    crt,
    exact_order_element,
    inverse,
    multiplicative_kangaroo,
    pow_mod_manual,
    small_prime_factors,
)
from Python.Set8.protocol import MultiplicativeVictim, encode_integer, tag_matches

P = int(
    "11470374874925275658116663507232161402086650258453896274534991676898999262"
    "641581519101074740642369848233294239851519212341844337347119899874391456329"
    "785623"
)
Q = 335062023296420808191071248367701059461
J = (P - 1) // Q
G = int(
    "62295233533396129697815926608474108588988135873845993997829017993606363556"
    "674025855516778300905856739796346610314008264748661165735081156063058701318"
    "3357"
)
Y20 = int(
    "77600738480326895053950057056773658766546291892980527757545976074466175586"
    "003940767648142360819916430942398867724810522540103237801650939552364299146"
    "07119"
)
Y40 = int(
    "93888974780133995506941146144987906910341874530893552596026140741329188438"
    "998332773974481442458832256117269120258467729753259327949096552153299418090"
    "13733"
)
X20 = 705485
X40 = 359579674340
BOB_SECRET = 289819783982947128902498613471169515821


@dataclass(frozen=True)
class KangarooResult:
    vector20: int
    vector40: int
    residue: int
    residue_modulus: int
    quotient: int
    recovered: int
    moduli: tuple[int, ...]
    residues: tuple[int, ...]


def _partial_confinement(
    secret: int, *, manual: bool
) -> tuple[int, int, tuple[int, ...], tuple[int, ...]]:
    victim = MultiplicativeVictim(secret, P)
    power = pow_mod_manual if manual else pow
    factors = small_prime_factors(J, (1 << 16) - 1)
    residues = []
    for order in factors:
        element = exact_order_element(P, P - 1, order, count(2), power=power)
        packet = victim.exchange(element, power=power)
        shared = 1
        for residue in range(order):
            if tag_matches(packet, encode_integer(shared)):
                residues.append(residue)
                break
            shared = shared * element % P
        else:
            raise RuntimeError("subgroup oracle failed")
    residue, period = crt(residues, factors)
    return residue, period, factors, tuple(residues)


@lru_cache(maxsize=2)
def solve(*, manual: bool = True) -> KangarooResult:
    power = pow_mod_manual if manual else pow
    vector20 = multiplicative_kangaroo(G, Y20, P, 0, 1 << 20, jump_bits=7, power=power)
    vector40 = multiplicative_kangaroo(G, Y40, P, 0, 1 << 40, jump_bits=23, power=power)
    residue, modulus, moduli, residues = _partial_confinement(BOB_SECRET, manual=manual)
    public = power(G, BOB_SECRET, P)
    reduced_base = power(G, modulus, P)
    reduced_target = public * inverse(power(G, residue, P), P) % P
    upper = (Q - 1 - residue) // modulus
    quotient = multiplicative_kangaroo(
        reduced_base, reduced_target, P, 0, upper, jump_bits=23, power=power
    )
    recovered = residue + quotient * modulus
    return KangarooResult(
        vector20,
        vector40,
        residue,
        modulus,
        quotient,
        recovered,
        moduli,
        residues,
    )


def challenge58() -> bool:
    result = solve(manual=True)
    reference = solve(manual=False)
    return (
        result == reference
        and result.vector20 == X20
        and result.vector40 == X40
        and result.recovered == BOB_SECRET
        and result.residue_modulus == prod(small_prime_factors(J, 65535))
    )


def main() -> None:
    result = solve()
    print(f"Official 2^20 index: {result.vector20}")
    print(f"Official 2^40 index: {result.vector40}")
    print(f"Recovered DH secret after confinement: {result.recovered}")


if __name__ == "__main__":
    main()
