"""Prepare kernel certificates for the public twist's actual manual factor scan.

Numeric blocks are untrusted data. Generic symbolic continuations prevent
reduction of the large original fuel during kernel type conversion. The
program's stopped branch handles all remaining fuel without enumerating it.
"""
from pathlib import Path
import json

ROOT = Path(__file__).resolve().parents[3]
LIMIT, WIDTH, GROUP, FUEL = (1 << 24)-1, 512, 16, 1 << 23
COUNT = 233970423115425145549737651362517029924


def advance(state):
    candidate, value, factors, done = state
    if done:
        return state
    if candidate <= LIMIT and candidate*candidate <= value:
        next_candidate = 3 if candidate == 2 else candidate+2
        if value % candidate == 0:
            while value > 0 and candidate > 1 and value % candidate == 0:
                value //= candidate
            factors = factors+[candidate]
        return next_candidate, value, factors, False
    return candidate, value, factors+([value] if 1 < value <= LIMIT else []), True


def literal(state):
    candidate, value, factors, done = state
    return f'⟨{candidate},{value},{str(factors).replace(" ","")},{str(done).lower()}⟩'


lines = ['import TwistTrialContinuation60', '', 'set_option autoImplicit false',
         'set_option Elab.async false', 'set_option maxRecDepth 65536',
         'set_option maxHeartbeats 0', '', 'namespace Cryptopals.TwistTrialCertificates60',
         'open CurveTrialBlocks59 TwistTrialContinuation60', '']
state = (2, COUNT, [], False)
lines += [f'def state0 : State := {literal(state)}', '']
blocks = 0
while not state[3]:
    for _ in range(WIDTH):
        state = advance(state)
    lines += [f'def state{blocks+1} : State := {literal(state)}',
              f'theorem block{blocks} : steps {LIMIT} {WIDTH} state{blocks} = state{blocks+1} := by',
              '  decide +kernel', '']
    blocks += 1
assert blocks*WIDTH <= FUEL
groups = []
for start in range(0, blocks, GROUP):
    end = min(start+GROUP, blocks)
    length = (end-start)*WIDTH
    groups.append((start, end, length))
    lines += [f'theorem group{start//GROUP} (tail : Nat) :',
              f'    finish {LIMIT} (tail+{length}) state{start} = finish {LIMIT} tail state{end} := by']
    for block in range(start, end):
        remaining = (end-block-1)*WIDTH
        if remaining:
            lines += [f'  rw [show tail+{remaining+WIDTH} = (tail+{remaining})+{WIDTH} by omega,',
                      f'    finish_steps {LIMIT} (tail+{remaining}) {WIDTH} state{block}, block{block}]']
        else:
            lines += [f'  rw [finish_steps {LIMIT} tail {WIDTH} state{block}, block{block}]']
    lines += ['']
result = state[2]
lines += [f'theorem completed : finish {LIMIT} {FUEL} state0 = {str(result).replace(" ","")} := by']
for index, (start, end, length) in enumerate(groups):
    tail = FUEL-end*WIDTH
    lines += [f'  rw [group{index} {tail}]']
lines += [f'  exact stopped_finish {LIMIT} {FUEL-blocks*WIDTH} state{blocks} (by rfl)', '',
          f'theorem manual_twist_factors : SubgroupPlan57.trialFrom {LIMIT} {FUEL} 2 {COUNT} = {str(result).replace(" ","")} :=',
          f'  (initial {LIMIT} {FUEL} 2 {COUNT}).symm.trans completed', '',
          'end Cryptopals.TwistTrialCertificates60', '']
(ROOT/'lean/TwistTrialCertificates60.lean').write_bytes('\n'.join(lines).encode('utf8'))
print(json.dumps(dict(pureMathematics=True, numericalBlocks=blocks, blockSteps=WIDTH,
                     symbolicGroups=len(groups), evaluatedSteps=blocks*WIDTH,
                     originalFuel=FUEL, stopped=True, factors=result, proofAccepted=False)))
