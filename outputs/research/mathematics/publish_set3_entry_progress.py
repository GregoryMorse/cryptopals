"""Record accepted Set 3 mathematics, including the nonzero token allocation."""
from datetime import UTC,datetime
from hashlib import sha256
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[3]
BASE='outputs/research/mathematics/'
CONTRACT='docs/benchmarks/pure-math-execution-contracts.json'
PROOF='docs/benchmarks/challenge-set3-entry-math-proofs.json'
PREFIX='docs/benchmarks/challenge-prefix-17-24.json'


def read(path):return json.loads((ROOT/path).read_text(encoding='utf8'))
def digest(path):return sha256((ROOT/path).read_bytes()).hexdigest()
def write(path,value):(ROOT/path).write_text(json.dumps(value,indent=2)+'\n',encoding='utf8')


proof=read(PROOF);prefix=read(PREFIX);ledger=read('docs/benchmarks/challenge-mathematics-1-66.json')
assert proof['passed'] and proof['completeS3R1'] and prefix['completeThirdEightMathematicalDispositions']
assert ledger['acceptedChallengeIds']==list(range(1,25)) and ledger['nextChallenge']==25
s=read(BASE+'controller-wip.json');assert s['liveOwnedProcess'] is None
for path,expected in s['protectedSourceSha256'].items():assert digest(path)==expected
c=read(CONTRACT);u=c['workUnits'][0];repair=u['requiredMathematicalRepairs'][3];packet=repair['rounds'][0]
assert packet['id']=='S3-R1' and packet['status']=='pending'
repair.update(status='checked',focusedHours=[0,0])
packet.update(status='checked',receipt=PROOF,receiptSha256=digest(PROOF))
for step,receipt,field in zip(packet['executionSteps'],[PROOF,PROOF,PREFIX],
    ['completeD17','completeD19','completeThirdEightMathematicalDispositions'],strict=True):
    step.update(status='checked',receipt=receipt,receiptSha256=digest(receipt),acceptanceField=field)
for package in packet['mathematicalPackages']:package.update(status='checked',receipt=PROOF)
packet['mathematicalPackages'][2]['action'] += (' Include the exact finite-uniform negative-token event, '
    'the existing 32-byte/window-2000 engineering profile, authentic-positive no-miss theorem and arbitrary-mixture allocation; retain the 16-byte legacy route explicitly.')
u['focusedHours']=u['baseFocusedHours'];c['provisionalFocusedHours']=[5,10]
u['orderedChallengeReview'][2].update(status='checked',receipt=PREFIX,receiptSha256=digest(PREFIX),
    acceptanceField='completeThirdEightMathematicalDispositions')
action=('R10.4e.2/D1: Challenges 1-24 have accepted mathematical dispositions. Resume strictly at '
    'Challenge 25; forty-two rows remain. Preserve language/crib, oracle and unique-readout domains '
    'and the 32-byte/window-2000 uniform-negative token engineering profile. Reuse accepted paper '
    'mathematics, and register only precise new required omissions before accepting the next ordered pass.')
c['currentInternalTaskContract']=action;c['currentUnitSubsteps'][0]['action']=action
c['recordedAtUtc']=datetime.now(UTC).isoformat()
c['estimateBasis']=('5-10 focused hours for the remaining 42 domain/event dispositions, errata and '
    'complexity composition, registration and publication, conditional on accepted proof reuse. '
    'All registered S1/S2/S3 proof reserves are retired. New required theory receives a bounded '
    'repair; build waits remain unknown until deduplication.')
c['completionCampaign']['rounds'][0]['acceptedComponentEvidence'].extend([
    dict(receipt=PROOF,sha256=digest(PROOF),acceptanceField='completeS3R1'),
    dict(receipt=PREFIX,sha256=digest(PREFIX),acceptanceField='completeThirdEightMathematicalDispositions')])
write(CONTRACT,c)

path=ROOT/'docs/PURE_MATH_ROUNDS.md';t=path.read_text(encoding='utf8')
lead,body=t.split('## Finish campaign: seven ordered rounds',1)
history=ROOT/'docs/PURE_MATH_ROUNDS_HISTORY.md'
history.write_text(history.read_text(encoding='utf8').rstrip()+
    '\n\n## Superseded first-sixteen/S3-R1 current notice (2026-11-16)\n\n'+lead.rstrip()+'\n',encoding='utf8')
lead='''# Remaining mathematics: execution rounds

Updated 2026-11-16 after **first-24 mathematical disposition acceptance**.

**7 acceptance rounds / 20 pending units / 60 ordered primary actions remain.**
[The complete instructions](PURE_MATH_EXECUTION.md) give every exact statement,
dependency, procedure, validation/rejection check, evidence and commit boundary.
Three of ten ordered challenge passes are checked. Every advanced challenge
55-66 retains its specific mathematical checklist.

**Current: R10.4e.2/D1, Challenge 25. Twenty-four mathematical rows accepted;
42 remain.** [Set 1](CHALLENGE_SET1_MATHEMATICS.md),
[Set 2](CHALLENGE_SET2_MATHEMATICS.md) and
[Set 3](CHALLENGE_SET3_MATHEMATICS.md) retain their exact data/oracle domains.
There are 23 empty whole-event allocations and one exact finite-uniform
allocation for token classification. The latest fresh query checks 176
names, including 63 new declarations. The accepted entry receipt union has
486 distinct names and 53 sources; this is not a fresh combined publication.

All registered S1/S2/S3 entry repairs are accepted and their reserves are
retired. Padding recovery is Boolean-oracle-only with a 4352-per-block cap;
ragged/common-width CTR reconstruction and public crib derivation compose.
Actual MT observations/searches are reused. Unique seed readout remains
conditional, and language/crib admission is explicit. The 32-byte token
profile meets 2^-128 for uniform negatives and a window <=2000; the 16-byte
legacy route stays visible and native profile selection/checking is open.

Padding/CTR sources pass under 2048 MiB Job caps. The finite-set import and
combined token modules use the justified 3072 MiB envelope, with a retained
2048 MiB import failure; the largest final peak is 2284.914 MiB. Internal
Lean limits remain 2048 MiB. No native protocol source was changed or run.

The [43-paper scope](PAPER_SCOPE_ALL_43.md) remains accepted. Reuse exact
proof receipts and reopen theory only for a precise required omission.
The remaining **5-10 focused-hour review/publication allowance plus build
waits** is low confidence and conditional on reuse. New required proofs
receive a bounded repair and explicit revised estimate. Build waits are
forecast after dependency deduplication.

Published combined baseline: **8691**, until R11's fresh complete source/name/
standard-axiom build passes. Protected delegated files remain hash-checked
only. Earlier notices are preserved in the planning history.

'''
t=lead+'## Finish campaign: seven ordered rounds'+body
t=t.replace('6-12','5-10').replace('6'+chr(8211)+'12','5'+chr(8211)+'10')
t=t.replace('| R10.4e | 3'+chr(8211)+'6 |','| R10.4e | 2'+chr(8211)+'4 |')
path.write_text(t,encoding='utf8')
path=ROOT/'docs/PURE_MATH_NEXT.md';t=path.read_text(encoding='utf8');_,body=t.split('There are **7 acceptance rounds',1)
lead='''# Remaining pure mathematics

**Current: R10.4e.2/D1, Challenge 25. Twenty-four mathematical rows accepted;
42 remain.** Three of ten ordered passes are checked. All registered entry
repairs are accepted and their reserves are retired. See the exact
[Set 3 domains and token allocation](CHALLENGE_SET3_MATHEMATICS.md).

The entry receipt union has 486 distinct names and 53 sources, including
the latest 176-name query/63 new declarations. Unique-seed, language/crib,
oracle and uniform-negative laws stay visible. Token engineering uses the
existing 32-byte/window-2000 configuration; legacy 16-byte/native follow-ups
remain explicit. This is not R11's fresh combined publication.

'''
t=lead+'There are **7 acceptance rounds'+body
t=t.replace('6-12','5-10').replace('| 3-6 |','| 2-4 |')
t=t.replace('1. Inspect challenges 1 through 66 in order.', '1. Resume at Challenge 25 and inspect through 66 in order, retaining the accepted 1-24 rows.')
path.write_text(t,encoding='utf8')
path=ROOT/'docs/CHALLENGE_SET3_ENTRY_WORK.md';t=path.read_text(encoding='utf8');title,body=t.split('\n',1)
path.write_text(title+'''

**Current: S3-R1 accepted.** [The 176-name source receipt](CHALLENGE_SET3_ENTRY_ACCEPTANCE.md)
includes 63 new declarations. [The ordered 17-24 component](CHALLENGE_SET3_MATHEMATICS.md)
and its seven empty/one finite-uniform whole allocations pass. The 1-2-hour
reserve is retired; the registration and original estimate below are historical.
'''+body,encoding='utf8')

notice='''## Current first-24 mathematical disposition acceptance - 2026-11-16

[Challenges 17-24](CHALLENGE_SET3_MATHEMATICS.md) join the earlier sixteen:
**24 ordered mathematical rows accepted, 42 remaining, next Challenge 25**.
The [S3-R1 source receipt](CHALLENGE_SET3_ENTRY_ACCEPTANCE.md) checks 176 exact
names and adds 63 declarations. The accepted entry receipt union has 486
distinct names and 53 sources; it is not a fresh combined publication.

Boolean-oracle-only padding recovery has a 4352-per-block query bound.
Actual ragged/common-width CTR readout, public crib derivation and guards
compose. MT actual-observation cloning and complete matching are reused;
unique readout and language/crib admissions remain explicit. The token
whole event has an exact finite-uniform bound: the existing 32-byte route
and window <=2000 meet 2^-128 for authentic recent positives/uniform negatives
and their mixtures. No MT-word IID/uniformity assumption is used. The legacy
16-byte configuration and first-match reference uniqueness restriction stay
visible; native profile selection/execution remains a release requirement.

New padding/CTR sources pass at 2048 MiB. The finite-set/combined modules
use a justified 3072 MiB Job envelope after a retained 2048 MiB import failure;
the highest final peak is 2284.914 MiB. All internal Lean caps stay 2048 MiB.
No native protocol source changed or ran; protected hashes still match.

The plan remains **7 rounds / 20 pending units / 60 primary actions**, with
three of ten challenge passes checked. All entry-proof reserves are retired.
Remaining conditional review/publication allowance: **5-10 focused hours plus
build waits**. The all-43 paper scope stays accepted; the full 66-row,
complexity/A6e.2 and R11 gates remain open. Published combined baseline: 8691.
Earlier notices below are historical.

'''
for file in ['docs/MATHEMATICAL_GAPS.md','docs/REMAINING_GAPS.md','docs/RESEARCH_PAPERS.md',
    'docs/RELIABILITY.md','docs/FORMALIZATION_STATUS.md']:
    path=ROOT/file;t=path.read_text(encoding='utf8');title,body=t.split('\n',1)
    body=body.replace('## Current first-sixteen mathematical','## Historical first-sixteen mathematical',1)
    path.write_text(title+'\n\n'+notice+body.lstrip('\n'),encoding='utf8')

s.update(recordedAtUtc=datetime.now(UTC).isoformat(),currentReceipt=PREFIX,
    currentProofMap='docs/CHALLENGE_SET3_MATHEMATICS.md',provisionalFocusedHours=[5,10],
    remainingInternalProofRounds=[],additionalDetailedRepairActions=0,
    currentDetailedMathematicalAction='R10.4e.2/D1/25',nextConcreteAction=action,
    executionContractsSha256=digest(CONTRACT),planSha256=digest('docs/PURE_MATH_ROUNDS.md'),
    planRevision='R10.4e.2: S3-R1 and first 24 mathematical dispositions accepted; resume Challenge 25, 42 rows remain.',
    thisGoalTurnNewEndpoints=63,thisGoalTurnNewMathematicalModules=4,completeS3R1=True,
    acceptedOrderedMathematicalChallengeIds=list(range(1,25)),nextOrderedMathematicalChallenge=25,
    acceptedEmptyWholeEventCount=23,acceptedFiniteUniformAllocationCount=1,
    currentGoalTurnClassification='progress')
write(BASE+'controller-wip.json',s)
print(json.dumps(dict(passed=True,acceptedRows=24,remainingRows=42,nextChallenge=25,
    newDeclarations=63,sourceUnion=53,receiptUnionNames=486,remainingRounds=7,pendingUnits=20)))
