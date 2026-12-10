"""Challenge 57: recover a DH exponent with small-subgroup confinement."""

from dataclasses import dataclass

from Python.Set8.number_theory import (
    crt,
    exact_order_element,
    pow_mod_manual,
    small_prime_factors,
)
from Python.Set8.protocol import (
    AuthenticatedMessage,
    MultiplicativeVictim,
    encode_integer,
    tag_matches,
)

P = int(
    "71997739973919110306099993177739412743227643334286989217363396439283464537"
    "000853588029739004855929104754800897261407081024749574299035313695899693187"
    "16771"
)
G = int(
    "45653563970957406554368545034838268321361061416395634877324381953436904376"
    "061178283180424182381848962123523291186081000831875350334020105995126416746"
    "44143"
)
Q = 236234353446506858198510045061214171961
J = (P - 1) // Q
BOB_SECRET = 193627800198313205414788639547381244731
ALICE_SECRET = 83649384929387493857493847388493748375


@dataclass(frozen=True)
class ConfinementResult:
    recovered: int
    secret: int
    residues: tuple[int, ...]
    moduli: tuple[int, ...]
    modulus_product: int

    @property
    def tag_comparisons(self) -> int:
        total = 0
        for residue in self.residues:
            total += residue + 1
        return total


@dataclass(frozen=True)
class HonestAlice:
    secret: int

    def public_key(self, *, manual: bool = True) -> int:
        power = pow_mod_manual if manual else pow
        return power(G, self.secret, P)

    def accepts(
        self, bob_public: int, packet: AuthenticatedMessage, *, manual: bool = True
    ) -> bool:
        power = pow_mod_manual if manual else pow
        shared = power(bob_public, self.secret, P)
        return tag_matches(packet, encode_integer(shared, manual=manual), manual=manual)


def honest_exchange(*, manual: bool = True) -> bool:
    alice = HonestAlice(ALICE_SECRET)
    bob = MultiplicativeVictim(BOB_SECRET, P)
    power = pow_mod_manual if manual else pow
    bob_public = bob.public_key(G, power=power)
    packet = bob.exchange(alice.public_key(manual=manual), power=power, manual=manual)
    return alice.accepts(bob_public, packet, manual=manual)


def recover_residue(
    victim: MultiplicativeVictim, order: int, *, manual: bool = True
) -> int:
    if order < 2:
        raise ValueError("subgroup order must exceed one")
    power = pow_mod_manual if manual else pow
    element = exact_order_element(P, P - 1, order, range(2, P), power=power)
    response = victim.exchange(element, power=power, manual=manual)
    shared = 1
    for residue in range(order):
        if tag_matches(response, encode_integer(shared, manual=manual), manual=manual):
            return residue
        shared = shared * element % P
    raise RuntimeError("authenticated oracle did not identify a subgroup residue")


def solve(secret: int = BOB_SECRET, *, manual: bool = True) -> ConfinementResult:
    if not 0 <= secret < Q:
        raise ValueError("secret must lie in the base subgroup")
    victim = MultiplicativeVictim(secret, P)
    moduli: list[int] = []
    residues: list[int] = []
    product = 1
    for order in small_prime_factors(J, (1 << 16) - 1):
        moduli.append(order)
        residues.append(recover_residue(victim, order, manual=manual))
        product *= order
        if product > Q:
            break
    recovered, modulus_product = crt(residues, moduli, manual=manual)
    power = pow_mod_manual if manual else pow
    if not 0 <= recovered < Q or power(G, recovered, P) != victim.public_key(
        G, power=power
    ):
        raise RuntimeError("subgroup residues failed public-key verification")
    return ConfinementResult(
        recovered, secret, tuple(residues), tuple(moduli), modulus_product
    )


def challenge57() -> bool:
    result = solve(manual=True)
    reference = solve(manual=False)
    boundaries_agree = all(
        (boundary := solve(secret, manual=True)) == solve(secret, manual=False)
        and boundary.recovered == secret
        and boundary.modulus_product > Q
        for secret in (1, Q - 1)
    )
    return (
        boundaries_agree
        and honest_exchange(manual=True)
        and honest_exchange(manual=False)
        and pow_mod_manual(G, Q, P) == 1
        and result.modulus_product > Q
        and result.recovered == result.secret
        and result == reference
    )


def main() -> None:
    result = solve()
    print(f"Recovered DH secret: {result.recovered}")
    print(f"Pairwise-coprime subgroup product exceeds q: {result.modulus_product > Q}")


if __name__ == "__main__":
    main()
