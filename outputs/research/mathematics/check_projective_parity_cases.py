"""Independent finite checks for the proposed general P29-R1 theorem.

These enumerate small GL(2) groups, not challenge executions. They do not
replace a quantified Lean proof or establish a modular-fiber interpretation.
"""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
TARGET = ROOT/'outputs/research/mathematics/projective-parity-finite-cases.json'


def power(base, exponent, modulus):
    value = 1
    while exponent:
        if exponent % 2:
            value = value*base % modulus
        base = base*base % modulus
        exponent //= 2
    return value


def multiply(left, right, p):
    a,b,c,d = left
    e,f,g,h = right
    return ((a*e+b*g)%p,(a*f+b*h)%p,(c*e+d*g)%p,(c*f+d*h)%p)


def matrix_action(matrix, p, inverse):
    a,b,c,d = matrix
    image = []
    for r in range(p+1):
        x,y = (1,0) if r == p else (r,p-1)
        u,v = (a*x+b*y)%p,(c*x+d*y)%p
        assert u or v
        image.append(p if not v else -u*inverse[v]%p)
    assert set(image) == set(range(p+1))
    return image


def cycle_lengths(image):
    seen, lengths = set(), []
    for start in range(len(image)):
        if start in seen:
            continue
        cursor, size = start, 0
        while cursor not in seen:
            seen.add(cursor)
            size += 1
            cursor = image[cursor]
        assert cursor == start
        lengths.append(size)
    return sorted(lengths)


def compute():
    rows = []
    for p in [3,5,7,11,13]:
        inverse = [0]+[power(x,p-2,p) for x in range(1,p)]
        assert all(x*inverse[x]%p == 1 for x in range(1,p))
        classes = {k:0 for k in ['scalar','repeated_eigenvalue','split','nonsplit']}
        count = 0
        for a,b,c,d in product(range(p),repeat=4):
            determinant = (a*d-b*c)%p
            if not determinant:
                continue
            matrix = (a,b,c,d)
            cycles = cycle_lengths(matrix_action(matrix,p,inverse))
            symbol = 1 if power(determinant,(p-1)//2,p) == 1 else -1
            assert power(determinant,(p-1)//2,p) in [1,p-1]
            assert (1 if (p+1-len(cycles))%2 == 0 else -1) == symbol
            assert (1 if len(cycles)%2 == 0 else -1) == symbol
            delta = ((a+d)**2-4*determinant)%p
            kind = ('scalar' if not b and not c and a == d else
                'repeated_eigenvalue' if not delta else
                'split' if power(delta,(p-1)//2,p) == 1 else 'nonsplit')
            classes[kind] += 1
            if a:
                lower = (1,0,c*inverse[a]%p,1)
                diagonal = (a,0,0,determinant*inverse[a]%p)
                upper = (1,b*inverse[a]%p,0,1)
                assert multiply(multiply(lower,diagonal,p),upper,p) == matrix
            else:
                moved = multiply((0,p-1,1,0),matrix,p)
                assert moved[0] and not moved[2] and moved[3]
            count += 1
        assert count == (p*p-1)*(p*p-p) == sum(classes.values())
        rows.append(dict(prime=p,invertibleMatrices=count,classes=classes))
    return dict(passed=True,pureMathematicsOnly=True,
        sourceSha256=sha256(Path(__file__).read_bytes()).hexdigest(),
        coordinateSourceSha256=sha256((ROOT/'lean/SEAPrimeProjectiveLines.lean').read_bytes()).hexdigest(),
        convention='none -> (1,0); some r -> (r,-1); coordinate=-x/y; p represents none in this finite checker.',
        cases=rows,totalInvertibleMatrices=sum(row['invertibleMatrices'] for row in rows),
        checked='All projective permutations, full cycles INCLUDING fixed points, Euler determinant character, and pivot-based Gaussian factorization.',
        fixedPointWarning=dict(prime=3,matrix=[1,1,0,1],cycleLengths=[1,3],fullCycleCount=2,
            nontrivialCycleCount=1,correctSign=1,incorrectSignFromNontrivialCycleCount=-1),
        generalLeanTheoremProved=False,modularFiberFactorizationProved=False,
        newFailureProbabilityClaim=False,completeR104c2=False,completeGoal=False)


result = compute()
if sys.argv[1:] == ['--write']:
    TARGET.write_text(json.dumps(result,indent=2)+'\n',encoding='utf8')
else:
    assert not sys.argv[1:]
    assert json.loads(TARGET.read_text(encoding='utf8')) == result
print(json.dumps(dict(passed=True,matrices=result['totalInvertibleMatrices'],
    primes=len(result['cases']),generalTheoremProved=False)))
