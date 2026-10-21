"""Enumerate the small modular groups for the SEA eta-character proof.

This generates candidate finite lookup tables only. Lean must independently
check each resulting homomorphism and its generator values.
"""

from collections import deque
from itertools import product


def multiply(a: tuple[int, ...], b: tuple[int, ...], modulus: int) -> tuple[int, ...]:
    x, y, z, w = a
    p, q, r, s = b
    return ((x*p + y*r) % modulus, (x*q + y*s) % modulus,
            (z*p + w*r) % modulus, (z*q + w*s) % modulus)


def character_table(modulus: int, weight_s: int, weight_t: int) -> dict[tuple[int, ...], int]:
    identity = (1, 0, 0, 1)
    generators = [((0, -1 % modulus, 1, 0), weight_s),
                  ((1, 1, 0, 1), weight_t)]
    table = {identity: 0}
    queue = deque([identity])
    while queue:
        matrix = queue.popleft()
        for generator, increment in generators:
            successor = multiply(matrix, generator, modulus)
            character = (table[matrix] + increment) % modulus
            if successor in table:
                if table[successor] != character:
                    raise ValueError(f"character does not descend modulo {modulus}")
            else:
                table[successor] = character
                queue.append(successor)
    expected = {
        entries for entries in product(range(modulus), repeat=4)
        if (entries[0]*entries[3] - entries[1]*entries[2]) % modulus == 1
    }
    if set(table) != expected:
        raise ValueError(f"generator enumeration incomplete modulo {modulus}")
    return dict(sorted(table.items()))


if __name__ == "__main__":
    for modulus, weight_s, weight_t in ((3, 0, 1), (4, 1, 1)):
        table = character_table(modulus, weight_s, weight_t)
        counts = {i: sum(value == i for value in table.values())
                  for i in range(modulus)}
        print(f"SL2(ZMod {modulus}): {len(table)} elements, character bins {counts}")
        for matrix, exponent in table.items():
            print(*matrix, exponent)
