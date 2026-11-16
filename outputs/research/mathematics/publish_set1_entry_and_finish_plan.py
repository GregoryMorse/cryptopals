"""Record the accepted entry repair and the complete ordered math finish plan."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
CONTRACT = 'docs/benchmarks/pure-math-execution-contracts.json'
RECEIPT = 'docs/benchmarks/challenge-set1-entry-math-proofs.json'


def read(path):
    return json.loads((ROOT / path).read_text(encoding='utf8'))


def digest(path):
    return sha256((ROOT / path).read_bytes()).hexdigest()


def write(path, value):
    (ROOT / path).write_text(json.dumps(value, indent=2) + '\n', encoding='utf8')


accepted = read(RECEIPT)
assert accepted['passed'] and accepted['completeS1R1'] and not accepted['completeGoal']
state = read(BASE + 'controller-wip.json')
assert state['liveOwnedProcess'] is None
for path, expected in state['protectedSourceSha256'].items():
    assert digest(path) == expected
c = read(CONTRACT)
assert c['nextTask'] == 'R10.4e.2' and len(c['workUnits']) == 20
u = c['workUnits'][0]
repair, = u['requiredMathematicalRepairs']
packet, = repair['rounds']
repair.update(status='checked', focusedHours=[0, 0])
packet.update(status='checked', receipt=RECEIPT, receiptSha256=digest(RECEIPT))
for step, field in zip(packet['executionSteps'], ['completeS1E1', 'completeS1E4', 'completeS1E6'], strict=True):
    step.update(status='checked', receipt=RECEIPT, receiptSha256=digest(RECEIPT), acceptanceField=field)
for package in packet['mathematicalPackages']:
    package.update(status='checked', receipt=RECEIPT)

# The first general-program omission shows that the old mechanical-ledger
# estimate did not cover inspecting all 66 actual theorem domains. Rebase
# the review allowance explicitly; no unknown new theory is priced as done.
u['baseFocusedHours'] = u['focusedHours'] = [1.5, 3]
c['workUnits'][1]['focusedHours'] = [0.5, 1]
c['provisionalFocusedHours'] = [5, 10]
c['forecastConfidence'] = 'low; conditional on reuse; newly evidenced required theory is separately estimated'
c['estimateBasis'] = ('5-10 focused hours covers the remaining 66-domain/whole-event audit, '
    'errata and complexity composition, registration and publication work assuming existing '
    'proof reuse. Source-build waits remain unpriced until deduplication. This is not '
    'a finish commitment or an allowance for arbitrary undiscovered new mathematics.')

groups = [
    (1, 8, 'Manual codecs, complete finite score searches, repeating-key program, manual AES and ECB detection'),
    (9, 16, 'Padding domains, byte/block equations, message boundaries and complete finite candidate selection'),
    (17, 24, 'All-block reconstruction, stream indexing, MT arithmetic and finite recovery/exhaustion'),
    (25, 32, 'Stream/hash/HMAC mathematics, complete search and explicit timing-noise law'),
    (33, 40, 'Group arithmetic, prime/inverse admissions, modular roots and CRT reconstruction'),
    (41, 48, 'Complete interval/integer arithmetic, signature predicates and all bounded search events'),
    (49, 54, 'MAC/hash algebra, compression and collision compositions with every finite fallback'),
    (55, 56, 'Wang/Naito complete collision composition and conditional RC4 whole failure'),
    (57, 60, 'Group orders, bounded logs, both curve counters, twist and sign reconstruction'),
    (61, 66, 'Signature key selection, LLL, field/factorization/rank/affine and signed-fault mathematics'),
]
u['orderedChallengeReview'] = [dict(id='D1.'+str(i), challenges=list(range(lo, hi+1)),
    status='pending', acceptsByPlanning=False,
    requiredExit=focus + '. For each challenge in this interval produce its actual manual algorithm '
        'and domain, exact theorem/source receipt, reference-route disposition, complete bad event '
        'and finite total allocation or deterministic zero-failure theorem; stop on an evidenced missing proof.')
    for i, (lo, hi, focus) in enumerate(groups, 1)]
checks = [
    (55, 'Compose the corrected Wang and Naito path with the actual source modifier, collision readout, complete finite work and deterministic completion. Distinguish the proved completion from a paper average or a fresh-block success law; keep corrected formulas and scope explicit.', 'paper-scope-p19-p20'),
    (56, 'Reuse the user-approved H_RC4 population premise and cached empirical support. Check every calibration rejection, true rejection, wrong output, no release and finite exhaustion event in the whole-cookie union. Retain the exact finite constants; do not replace the hypothesis by a sampled population proof.', 'paper-scope-p21-p24'),
    (57, 'Check exact subgroup orders, element admission, CRT range/uniqueness and complete candidate mathematics. Separate the concrete tag/hash population law and delegated host interpretation; do not inspect or import the protected host draft or classify its unknown behavior as proved.', 'paper-scope-p25-p36'),
    (58, 'Check the complete bounded discrete-log interval, kangaroo walk/collision semantics, interval endpoints, reconstruction and deterministic completion. Both published intervals and confinement composition need their full work/exhaustion accounting, not only a successful trace.', 'paper-scope-p25-p36'),
    (59, 'Reuse both original-input Schoof and SEA cardinality routes. Verify auxiliary-prime production and primality admissions, CRT/Hasse uniqueness, exceptional fibers, Elkies and Atkin branches, eta modularity, exact fallback, signed input heights and supported cost domains.', 'paper-scope-p28-p30a'),
    (60, 'Check the complete reduced Montgomery ladder, curve and twist order, exceptional points, x-only sign ambiguity, correlated signs, CRT residues and the remaining bounded logarithm. Require all admissible sign branches and finite fallback costs, rather than assuming the correct sign.', 'paper-scope-p25-p36'),
    (61, 'Audit both ECDSA and RSA key-selection variants, changed generator/public-key equations, local logs, exact periods, generalized CRT and primality certificates. Separate literal successful certificates from a general bounded search/recovery theorem and its total failure allocation.', 'paper-scope-p25-p36'),
    (62, 'Match the exact hidden-number lattice, sentinels, source LLL invariants, finite reduction and bit-work theorem to the actual readout domain. Do not infer extraction from short-vector existence or the disproved fixed-target direction gap. Any required wider extraction or input bridge needs an explicit new bounded mathematical repair.', 'paper-scope-p25-p36'),
    (63, 'Check the full field/byte convention and GHASH equations, square-free/distinct/equal-degree factorization, multiplicities, inseparability, zero and multiple roots, complete reconstruction and deterministic candidate selection. Include splitter exhaustion or the exact complete fallback budget.', 'paper-scope-p37-p41'),
    (64, 'Reuse the computed editable matrix and finite controller: candidate preservation, actual rank progress, canonical terminal readout, zero-versus-nonzero final probe and the full 16646018-query cap. Preserve observation meanings; a recovered fixture is not a whole adaptive-controller proof.', 'paper-scope-p37-p41'),
    (65, 'Check the actual length encoding and affine delta, all-word matrix/solver composition, forced cancellation, retained accepted edit and rejected/no-success behavior. Compose the entire affine attempt with the Challenge 64 fallback and charge both work and every applicable failure event.', 'paper-scope-p37-p41'),
    (66, 'Keep the official artificial operation-fault oracle and historical carry-fault extension distinct. Check raw/group observation arithmetic, complete signed candidates, zero/leading ambiguity, finite source-prefix coverage, wrong-or-none law and work; do not infer adaptive density from a single primitive pair count.', 'paper-scope-p40-p41'),
]
u['advancedMathematicalChecks'] = [dict(challenge=n, status='pending', requiredCheck=claim,
    inputAnchors=['docs/RESEARCH_PAPERS.md', 'docs/benchmarks/'+receipt+'.json'])
    for n, claim, receipt in checks]
action = ('R10.4e.2/D1: S1-R1 E1/E4/E6 is accepted in the 167-name receipt. '
    'Resume at Challenge 7, retain the accepted general results for 1-6, and complete '
    'the exact 66-row manual/reference/domain/whole-failure ledger in challenge order. '
    'Use the ten registered interval passes and twelve explicit advanced mathematical '
    'checks; no pass is accepted merely by planning or supporting source compilation.')
c['currentInternalTaskContract'] = action
c['currentUnitSubsteps'][0]['action'] = action
c['recordedAtUtc'] = datetime.now(UTC).isoformat()
c['completionCampaign']['objective'] = ('Finish the remaining pure-mathematical scope and '
    'complexity compositions in the first two acceptance rounds, then register, freshly '
    'compile and publish the same mathematical state in five verification/release rounds. '
    'S1-R1 is accepted; review all 66 exact domains/events in order and repair only specific '
    'evidenced omissions before acceptance. No required mathematics may disappear into a '
    'delegated host handoff.')
write(CONTRACT, c)

plan_path = ROOT / 'docs/PURE_MATH_ROUNDS.md'
plan = plan_path.read_text(encoding='utf8')
lead, remainder = plan.split('## Finish campaign: seven ordered rounds', 1)
history = ROOT / 'docs/PURE_MATH_ROUNDS_HISTORY.md'
with history.open('a', encoding='utf8') as stream:
    stream.write('\n\n## Superseded pre-S1-R1 current notice (2026-11-16)\n\n'+lead)
new_lead = '''# Remaining mathematics: execution rounds

Updated 2026-11-16 after **S1-R1 complete-entry acceptance**.

**7 acceptance rounds / 20 pending units / 60 ordered actions remain.**
The [complete agent instructions](PURE_MATH_EXECUTION.md) give every unit
its exact statement, dependencies, ordered procedure, acceptance and rejection
checks, output, estimate and commit boundary. Ten ordered challenge-review
passes subdivide D1; the twelve advanced challenges each have a specific
mathematical checklist. These subdivisions are not extra acceptance rounds.

**Current: R10.4e.2/D1, resume at Challenge 7.**
[S1-R1](CHALLENGE_SET1_ENTRY_ACCEPTANCE.md) now checks **167 exact names**,
including **61 new general proof declarations**, over 22 pinned sources.
It closes E1/E4/E6: complete manual codec, all-line selection and finite
repeating-XOR ranking/column/key/plaintext/shortest-period programs. Their
language/ranking admission remains explicit. This proof component does not
itself accept all 66 challenge dispositions or native/reference realization.

The [43-paper ledger](PAPER_SCOPE_ALL_43.md) is already accepted: 256
result bundles, 5507 directly mapped names, an 8421-name result/supporting
corpus and 3749 pinned sources. Reuse accepted Wang/Naito, conditional RC4,
Schoof/SEA, signs/LLL, field/rank/affine and historical fault mathematics
on their stated domains. Reopen only a specifically evidenced omission.

**Rebased review/publication allowance: 5-10 focused hours plus build waits**,
low confidence and conditional on proof reuse. The 66 actual theorem-domain
review needs more allowance than mechanical row generation. The completed
S1-R1 reserve is retired. Undiscovered required new proofs are not silently
priced into this estimate; register their precise statement and bounded
repair when evidenced. Build waits are forecast after dependency deduplication.

The published combined baseline stays **8691** until R11's fresh combined
source/name/standard-axiom build passes. Component unions are not a new
publication count. The work remains pure mathematics; protected delegated
sources are hash-checked only, and native/population interpretations stay
explicit. Earlier current notices are retained in the planning history.

'''
plan = new_lead + '## Finish campaign: seven ordered rounds' + remainder
plan = plan.replace('4.5-9', '5-10').replace('4.5'+chr(8211)+'9', '5'+chr(8211)+'10')
plan = plan.replace('| R10.4e | 1.5'+chr(8211)+'3 |', '| R10.4e | 2'+chr(8211)+'4 |')
plan = plan.replace('20 units and their order stay fixed; the three P41-R proof rounds are internal to R10.4d.2 and add\ntwo remaining detailed proof actions after P41-R1/R2 and R3 probability acceptance. They do not inflate the outer unit count.',
    '20 units and their order stay fixed. The P41-R and S1-R1 internal proof rounds\nare accepted inputs and add no remaining proof actions.')
plan = plan.replace('scope/probability units and three complexity-composition units.',
    'scope/probability units (two remain) and three complexity-composition units.')
plan_path.write_text(plan, encoding='utf8')

next_path = ROOT / 'docs/PURE_MATH_NEXT.md'
t = next_path.read_text(encoding='utf8')
a = t.index('**Required bounded repair: S1-R1.**')
b = t.index('[The all-43 paper union is accepted]', a)
t = t[:a] + '''**S1-R1 is accepted.** Its [167-name component](CHALLENGE_SET1_ENTRY_ACCEPTANCE.md)
includes 61 new general entry/search declarations. E1/E4/E6 pass; their
1-2-hour proof reserve is retired. Resume at Challenge 7 while retaining
the source-level results for 1-6; complete disposition rows still need their
manual/reference and whole-event evidence. The generated plan contains ten
ordered challenge passes and specific mathematical checks for every 55-66.

''' + t[b:]
t = t.replace('4.5-9', '5-10').replace('| 1.5-3 |', '| 2-4 |')
t = t.replace('The registered Set 1 entry-composition repair reserves 1-2 focused hours.',
    'The estimate now prices actual theorem-domain review rather than only mechanical row generation; new required proofs are separately estimated.')
next_path.write_text(t, encoding='utf8')

worksheet = ROOT / 'docs/CHALLENGE_SET1_ENTRY_WORK.md'
t = worksheet.read_text(encoding='utf8')
title, body = t.split('\n', 1)
t = title + '''

**Current status: S1-R1 accepted.** E1/E4/E6 pass in the
[167-name component](CHALLENGE_SET1_ENTRY_ACCEPTANCE.md), with 61 new general
proof declarations and a 22-source union. The initial reserve is retired.
The remaining review/publication allowance is now 5-10 focused hours plus
build waits, conditional on reuse. Resume the ordered ledger at Challenge 7.
The registration and its original estimate below are retained as history.
''' + body
worksheet.write_text(t, encoding='utf8')

notice = '''## Current S1-R1 acceptance and complete finish plan - 2026-11-16

[The complete-entry repair](CHALLENGE_SET1_ENTRY_ACCEPTANCE.md) passes
**167 exact names**, including **61 new general proof declarations**, over
22 pinned sources. E1/E4/E6 now compose the actual manual codecs, all-line
selection and finite repeating-XOR ranking/column/key/plaintext/shortest-period
programs. Data-admission predicates remain visible; no universal English
identifiability or heuristic population law is claimed.

**Next: R10.4e.2/D1, Challenge 7**, retaining the general results for 1-6.
The [complete remaining plan](PURE_MATH_EXECUTION.md) contains **7 acceptance
rounds / 20 pending units / 60 ordered actions**, with ten ordered review
passes and a specific mathematical checklist for each challenge 55-66.
Every unit has dependencies, exact exit, validation/rejection criteria,
evidence and commit boundary. The earlier Set 1 repair reserve is retired.

The rebased **5-10 focused-hour review/publication allowance plus build waits**
is low confidence and conditional on proof reuse. Newly evidenced required
theory gets a named bounded repair; unknown proof work is not priced as done.
The exact 43-paper acceptance remains valid. The 66-row and whole-failure
ledgers, complexity/A6e.2 and R11 release remain open. Component receipts do
not replace the published combined baseline of 8691. No native/protocol code
was changed or executed; protected delegated files were hash-checked only.
Earlier notices below are historical.

'''
for path in ['docs/MATHEMATICAL_GAPS.md','docs/REMAINING_GAPS.md',
    'docs/RESEARCH_PAPERS.md','docs/RELIABILITY.md','docs/FORMALIZATION_STATUS.md']:
    text = (ROOT / path).read_text(encoding='utf8')
    title, body = text.split('\n', 1)
    body = body.replace('## Current exact 43-paper acceptance', '## Historical exact 43-paper acceptance', 1)
    (ROOT / path).write_text(title+'\n\n'+notice+body.lstrip('\n'), encoding='utf8')

state.update(recordedAtUtc=datetime.now(UTC).isoformat(),
    currentReceipt=RECEIPT, currentProofMap='docs/CHALLENGE_SET1_ENTRY_ACCEPTANCE.md',
    provisionalFocusedHours=[5,10], remainingInternalProofRounds=[],
    additionalDetailedRepairActions=0, currentDetailedMathematicalAction='R10.4e.2/D1/7',
    currentInternalTaskContract=action, nextConcreteAction=action,
    planRevision='R10.4e.2: S1-R1 accepted; ordered 66-domain review has ten passes and twelve advanced checks; 5-10 hour reuse allowance.',
    executionContractsSha256=digest(CONTRACT), planSha256=digest('docs/PURE_MATH_ROUNDS.md'),
    thisGoalTurnNewEndpoints=61, thisGoalTurnNewMathematicalModules=4,
    completeS1R1=True, completeR104e2=False)
write(BASE + 'controller-wip.json', state)
print(json.dumps(dict(passed=True, acceptedRepair='S1-R1', exactNames=167,
    newDeclarations=61, remainingRounds=7, remainingUnits=20,
    orderedPrimaryActions=60, challengePasses=10, advancedChecks=12,
    focusedHours=[5,10], next='R10.4e.2/D1/7')))
