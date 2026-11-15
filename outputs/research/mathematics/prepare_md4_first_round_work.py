"""Generate source-refined counters for all sixteen actual first-round writes."""
from hashlib import sha256
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
DEST = ROOT / 'lean/MD4FirstRoundWork55.lean'
PLAN = ROOT / 'outputs/research/mathematics/md4-first-round-work-plan.json'
CORE = '''import MD4StepWork55
import MD4FirstMiddleTail55

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 2000000

/-! Source-refined forward/inverse-step counts for the complete initial
sixteen target writes. Prefix replays are charged every time they occur;
no cache or paper-average saving is assumed. Mask/array/control operations
remain separate units. Generated private stage lemmas preserve every source
equation; the public final theorem is for every initial block. -/
namespace Cryptopals.MD4FirstRoundWork55

open MD4ModificationCore
abbrev Word := BitVec 32
abbrev Block := Vector Word 16
abbrev Report := MD4StepWork55.Report Block

def firstPrefix (state : MD4.State) (block : Block) (count : Nat) : MD4StepWork55.Report MD4.State :=
  MD4StepWork55.walk (fun index current => MD4.roundStep current 0 index block) state count

theorem prefix_result (state : MD4.State) (block : Block) (count : Nat) :
    (firstPrefix state block count).value = firstRoundPrefix state block count := by
  induction count with
  | zero => rfl
  | succ count ih =>
      simp only [firstPrefix, MD4StepWork55.walk] at ih ⊢
      rw [ih]
      rfl

theorem prefix_forward (state : MD4.State) (block : Block) (count : Nat) :
    (firstPrefix state block count).forward = count := MD4StepWork55.walk_forward _ _ _

theorem prefix_inverse (state : MD4.State) (block : Block) (count : Nat) :
    (firstPrefix state block count).inverse = 0 := MD4StepWork55.walk_inverse _ _ _

def force (state : MD4.State) (block : Block) (index : Fin 16) (target : Word) : Report :=
  let before := firstPrefix state block index.val
  let word := recoverFirstWord before.value[0] before.value[1] before.value[2] before.value[3]
    target (MD4.shift 0 index.val)
  ⟨rewriteWord block ⟨0, by decide⟩ index word, before.forward, before.inverse + 1⟩

theorem force_result (state : MD4.State) (block : Block) (index : Fin 16) (target : Word) :
    (force state block index target).value = forceFirstRoundStep state block index target := by
  simp only [force, prefix_result, forceFirstRoundStep]

theorem force_forward (state : MD4.State) (block : Block) (index : Fin 16) (target : Word) :
    (force state block index target).forward = index.val := by
  simp only [force, prefix_forward]

theorem force_inverse (state : MD4.State) (block : Block) (index : Fin 16) (target : Word) :
    (force state block index target).inverse = 1 := by
  simp only [force, prefix_inverse, Nat.zero_add]

def writeTarget (block : Block) (index : Fin 16) (ref1 ref2 : Nat)
    (target : Word → Word → Word → Word) : Report :=
  let raw := firstPrefix MD4.initial block (index.val + 1)
  let first := firstPrefix MD4.initial block ref1
  let second := firstPrefix MD4.initial block ref2
  let after := force MD4.initial block index (target raw.value[1] first.value[1] second.value[1])
  ⟨after.value, raw.forward + first.forward + second.forward + after.forward,
    raw.inverse + first.inverse + second.inverse + after.inverse⟩

theorem write_result (block : Block) (index : Fin 16) (ref1 ref2 : Nat)
    (target : Word → Word → Word → Word) :
    (writeTarget block index ref1 ref2 target).value =
      forceFirstRoundStep MD4.initial block index
        (target (firstRoundPrefix MD4.initial block (index.val + 1))[1]
          (firstRoundPrefix MD4.initial block ref1)[1]
          (firstRoundPrefix MD4.initial block ref2)[1]) := by
  simp only [writeTarget, force_result, prefix_result]

theorem write_forward (block : Block) (index : Fin 16) (ref1 ref2 : Nat)
    (target : Word → Word → Word → Word) :
    (writeTarget block index ref1 ref2 target).forward = 2 * index.val + 1 + ref1 + ref2 := by
  simp only [writeTarget, force_forward, prefix_forward]
  omega

theorem write_inverse (block : Block) (index : Fin 16) (ref1 ref2 : Nat)
    (target : Word → Word → Word → Word) :
    (writeTarget block index ref1 ref2 target).inverse = 1 := by
  simp only [writeTarget, force_inverse, prefix_inverse, Nat.zero_add]

'''

# name, original namespace, preceding report (if any), write or next report.
P = 'MD4NaitoPrefix55'
L = 'MD4FirstLowGuards55'
M = 'MD4FirstMiddle55'
T = 'MD4FirstMiddleTail55'
H = 'MD4FirstM14Guards55'
STAGES = [
    ('afterA1', P, None, (0, 0, 0, P + '.a1Target', 2)),
    ('afterD1', P, 'afterA1', (1, 1, 0, P + '.d1Target', 2)),
    ('afterC1', P, 'afterD1', (2, 2, 0, P + '.c1Target', 2)),
    ('preparedPrefix', P, 'afterC1', (3, 0, 0, P + '.b1Target', 1)),
    ('afterA2', L, 'preparedPrefix', (4, 4, 0, L + '.a2Target', 2)),
    ('afterD2', L, None, (5, 5, 0, L + '.d2Target', 2)),
    ('afterC2', L, 'afterD2', (6, 6, 0, L + '.c2Target', 2)),
    ('preparedLow', L, 'afterC2', (7, 7, 0, L + '.b2Target', 2)),
    ('firstEight', L, 'afterA2', 'preparedLow'),
    ('afterA3', M, None, (8, 8, 0, M + '.a3Target', 2)),
    ('afterD3', M, 'afterA3', (9, 9, 0, M + '.d3Target', 2)),
    ('firstTen', M, 'firstEight', 'afterD3'),
    ('afterC3', T, None, (10, 10, 0, T + '.c3Target', 2)),
    ('afterB3', T, 'afterC3', (11, 11, 0, T + '.b3Target', 2)),
    ('afterA4', T, 'afterB3', (12, 12, 0, T + '.a4Target', 2)),
    ('firstThirteen', T, 'firstTen', 'afterA4'),
    ('afterD4', H, None, (13, 13, 0, H + '.d4Target', 2)),
    ('afterC4', H, 'afterD4', (14, 14, 0, H + '.c4Target', 2)),
    ('preparedM14', H, 'afterC4', (15, 15, 14, H + '.b4Target', 3)),
    ('firstRoundSource', T, 'firstThirteen', 'preparedM14'),
]

text = CORE
counts = {}
for name, namespace, previous, operation in STAGES:
    original = namespace + '.' + name
    previous_counts = counts[previous] if previous else (0, 0)
    if isinstance(operation, str):
        assert previous
        body = 'MD4StepWork55.bind (' + previous + ' block) ' + operation
        needed = [previous + '_result', operation + '_result']
        own = counts[operation]
        count_lemmas = [previous, operation]
    else:
        index, ref1, ref2, target, arity = operation
        function = '(fun raw first second => ' + target + ' ' + ' '.join(['raw', 'first', 'second'][:arity]) + ')'
        # An ignored word parameter must be named with an underscore to keep
        # the final source build free of unused-variable diagnostics.
        function = function.replace('raw first second =>',
            'raw ' + ('first' if arity >= 2 else '_first') + ' ' + ('second' if arity == 3 else '_second') + ' =>')
        edit = 'writeTarget ' + ('prior' if previous else 'block') + ' ⟨' + str(index) + ', by decide⟩ ' + str(ref1) + ' ' + str(ref2) + ' ' + function
        body = 'MD4StepWork55.bind (' + previous + ' block) (fun prior => ' + edit + ')' if previous else edit
        needed = ([previous + '_result'] if previous else []) + ['write_result']
        own = (2 * index + 1 + ref1 + ref2, 1)
        count_lemmas = [previous] if previous else []
    counts[name] = tuple(a + b for a, b in zip(previous_counts, own))
    text += 'def ' + name + ' (block : Block) : Report :=\n  ' + body + '\n\n'
    text += 'private theorem ' + name + '_result (block : Block) :\n    (' + name + ' block).value = ' + original + ' block := by\n'
    simp = [name, 'MD4StepWork55.bind_value', *needed, original]
    if name == 'afterA1':
        simp.append('firstRoundPrefix')
    if not previous:
        simp.remove('MD4StepWork55.bind_value')
    text += '  simp only [' + ', '.join(simp) + ']\n\n'
    for field, count in zip(['forward', 'inverse'], counts[name]):
        simp = [name] + (['MD4StepWork55.bind_' + field] if previous else [])
        simp += [n + '_' + field for n in count_lemmas]
        if not isinstance(operation, str):
            simp.append('write_' + field)
        text += 'private theorem ' + name + '_' + field + ' (block : Block) :\n    (' + name + ' block).' + field + ' = ' + str(count) + ' := by\n'
        text += '  simp only [' + ', '.join(simp) + ']\n'
        text += '\n'

assert counts['firstRoundSource'] == (387, 16)
text += '''theorem first_round_result (block : Block) :
    (firstRoundSource block).value = MD4FirstMiddleTail55.firstRoundSource block :=
  firstRoundSource_result block

theorem first_round_forward (block : Block) : (firstRoundSource block).forward = 387 :=
  firstRoundSource_forward block

theorem first_round_inverse (block : Block) : (firstRoundSource block).inverse = 16 :=
  firstRoundSource_inverse block

theorem first_round_unit_steps (block : Block) :
    (firstRoundSource block).forward + (firstRoundSource block).inverse = 403 := by
  rw [first_round_forward, first_round_inverse]

theorem first_round_price (block : Block) (forwardPrice inversePrice : Nat) :
    MD4StepWork55.price forwardPrice inversePrice (firstRoundSource block) =
      forwardPrice * 387 + inversePrice * 16 :=
  MD4StepWork55.price_of_exact_counts _ _ _ (first_round_forward block)
    (first_round_inverse block) forwardPrice inversePrice

end Cryptopals.MD4FirstRoundWork55
'''
origins = {'lean/' + ns + '.lean': sha256((ROOT / 'lean' / (ns + '.lean')).read_bytes()).hexdigest()
    for ns in sorted({row[1] for row in STAGES} | {'MD4ModificationCore'})}
plan = dict(planOnly=True, originalSourceSha256=origins,
    stages=[dict(name=row[0], original=row[1] + '.' + row[0], previous=row[2],
        operation=list(row[3]) if isinstance(row[3], tuple) else row[3],
        forward=counts[row[0]][0], inverse=counts[row[0]][1]) for row in STAGES],
    generatedSourceSha256=sha256(text.encode()).hexdigest(),
    units='One actual MD4 roundStep or recoverFirstWord call; mask/array/control operations are separate.',
    completePreparation=False, completeW3=False, completeGoal=False)
if sys.argv[1:] == ['--check']:
    assert DEST.read_bytes() == text.encode()
    assert json.loads(PLAN.read_text(encoding='utf8')) == plan
else:
    assert not sys.argv[1:]
    DEST.write_bytes(text.encode())
    PLAN.write_text(json.dumps(plan, indent=2) + '\n', encoding='utf8')
print(json.dumps(dict(generatedOrVerified=True, stages=len(STAGES), forward=387, inverse=16,
    completePreparation=False, completeW3=False)))
