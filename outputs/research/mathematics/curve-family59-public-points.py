"""Generate public, independently kernel-checkable finite-field witnesses.

Pure arithmetic only: no protocol imports, secrets, services or native routes.
The generated data are certificates, never inputs to the coordinate scanner.
"""
import json
from pathlib import Path

P = 233970423115425145524320034830162017933
A = -95051
CASES = {
    210: (233970423115425145550826547352470124412, [3,11,23,31,89,4999,28411,45361]),
    504: (233970423115425145544350131142039591210, [5,7,61,12157,34693]),
    727: (233970423115425145545378039958152057148, [37,67,607,1979]),
}


def root(value):
    if value == 0:
        return 0
    if pow(value, (P-1)//2, P) != 1:
        return None
    odd, shifts = P-1, 0
    while odd % 2 == 0:
        odd //= 2
        shifts += 1
    nonresidue = 2
    while pow(nonresidue, (P-1)//2, P) != P-1:
        nonresidue += 1
    c, answer, residue = pow(nonresidue, odd, P), pow(value, (odd+1)//2, P), pow(value, odd, P)
    while residue != 1:
        index, squared = 0, residue
        while squared != 1:
            squared = squared*squared % P
            index += 1
        adjust = pow(c, 1 << (shifts-index-1), P)
        answer = answer*adjust % P
        c = adjust*adjust % P
        residue = residue*c % P
        shifts = index
    return min(answer, P-answer)


def add(left, right):
    if left is None:
        return right
    if right is None:
        return left
    x, y = left
    u, v = right
    if x == u and (y+v) % P == 0:
        return None
    numerator, denominator = (3*x*x+A, 2*y) if left == right else (v-y, u-x)
    slope = numerator * pow(denominator % P, -1, P) % P
    out_x = (slope*slope-x-u) % P
    return out_x, (slope*(x-out_x)-y) % P


def scale(point, scalar):
    result = None
    while scalar:
        if scalar & 1:
            result = add(result, point)
        scalar >>= 1
        if scalar:
            point = add(point, point)
    return result


records = []
for label, (cardinality, orders) in CASES.items():
    for x in range(1000):
        y = root((x*x*x+A*x+label) % P)
        if y is None:
            continue
        point = x, y
        projected = {str(order): scale(point, cardinality//order) for order in orders}
        if all(value is not None for value in projected.values()):
            assert scale(point, cardinality) is None
            assert all(scale(value, int(order)) is None for order, value in projected.items())
            records.append(dict(label=label, x=x, y=y, cardinality=cardinality, orders=orders,
                                projections=projected, scannerWitnessBound=x+1))
            break
    else:
        raise AssertionError(label)
target = Path(__file__).with_name('curve-family59-public-points.json')
target.write_text(json.dumps(dict(pureMathematicalCertificateData=True, field=P, a=A, points=records), indent=2)+'\n', encoding='utf8')
print(json.dumps(dict(points=[(r['label'],r['x'],r['y'],r['scannerWitnessBound']) for r in records],
                     note='Numerical evidence only until Lean checks the root and projection certificates.')))
