"""Prepare small kernel certificates for the unchanged manual trial program."""
from pathlib import Path
import json

ROOT = Path(__file__).resolve().parents[3]
LIMIT, WIDTH, TOTAL = 65535, 512, 32768
COUNTS = {210:233970423115425145550826547352470124412,
          504:233970423115425145544350131142039591210,
          727:233970423115425145545378039958152057148}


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


lines = ['import CurveTrialBlocks59', '', 'set_option autoImplicit false',
         'set_option Elab.async false', 'set_option maxRecDepth 65536',
         'set_option maxHeartbeats 0', '', 'namespace Cryptopals.CurveTrialCertificates59',
         'open CurveTrialBlocks59', '']
results = {}
for label, count in COUNTS.items():
    state = (2,count,[],False)
    lines += [f'def state_{label}_0 : State := {literal(state)}', '']
    for block in range(TOTAL//WIDTH):
        for _ in range(WIDTH):
            state = advance(state)
        lines += [f'def state_{label}_{block+1} : State := {literal(state)}',
                  f'theorem block_{label}_{block} : steps {LIMIT} {WIDTH} state_{label}_{block} = state_{label}_{block+1} := by',
                  '  decide +kernel', '']
    candidate, value, factors, done = state
    result = factors+([] if done else [value] if 1 < value <= LIMIT else [])
    results[label] = result
    lines += [f'theorem initial_{label} : finish {LIMIT} {TOTAL} state_{label}_0 =',
              f'    SubgroupPlan57.trialFrom {LIMIT} {TOTAL} 2 {count} := initial {LIMIT} {TOTAL} 2 {count}', '',
              f'theorem continuation_{label} : finish {LIMIT} {TOTAL} state_{label}_0 = {str(result).replace(" ","")} := by']
    for block in range(TOTAL//WIDTH):
        tail = TOTAL-(block+1)*WIDTH
        lines += [f'  rw [finish_steps {LIMIT} {tail} {WIDTH} state_{label}_{block}, block_{label}_{block}]']
    lines += ['  decide +kernel', '',
              f'theorem trial_{label} : SubgroupPlan57.trialFrom {LIMIT} {TOTAL} 2 {count} = {str(result).replace(" ","")} :=',
              f'  initial_{label}.symm.trans continuation_{label}', '']
lines += ['end Cryptopals.CurveTrialCertificates59', '']
(ROOT/'lean/CurveTrialCertificates59.lean').write_text('\n'.join(lines), encoding='utf8')
print(json.dumps(dict(pureMathematics=True, preparedBlocks=3*(TOTAL//WIDTH),blockSteps=WIDTH,
                     results=results, acceptsProofs=False)))
