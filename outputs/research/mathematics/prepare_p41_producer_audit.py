"""Prepare the owned mathematical query/plan; do not run any native route."""
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = ROOT / 'outputs/research/mathematics'
WORK = BASE / 'p41-producer-source'
MODULES = [
    'P256KnownLogProposal', 'P256ManualObservationProgram', 'P256ManualXObservation',
    'IntegerJacobianScalarMeter', 'P256SignedPathValue', 'P256RepresentativeCoverage',
    'P256BoundedPattern', 'P256StreamingRecovery', 'P256ControllerControlMeter',
    'P256ProducerMeter', 'P256ProducerStorage', 'P256ProducerRecoveryWork',
    'P256ProducerPriceExpansion',
]
AUDIT = 'AuditP41ProducerWork'
PROBABILITY = 'docs/benchmarks/p41-signed-reliability-events-proofs.json'
sys.path.insert(0, str(ROOT / 'scripts'))
from check_proof_coverage import without_comments


def read(path):
    return json.loads(path.read_text(encoding='utf8'))


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def inventory():
    prior = read(ROOT / PROBABILITY)
    assert prior['passed'] and prior['completeP41R3Probability']
    new_names = []
    for module in MODULES:
        text = without_comments((ROOT / 'lean' / (module + '.lean')).read_text(encoding='utf8'))
        namespaces = re.findall(r'^namespace (\S+)\s*$', text, re.M)
        assert namespaces == ['Cryptopals.' + module], module
        assert not re.search(r'\b(?:sorry|admit|axiom)\b', text), module
        new_names.extend('Cryptopals.' + module + '.' + name
            for name in re.findall(r'^(?:theorem|lemma)\s+(\w+)', text, re.M))
    names = prior['theoremNames'] + new_names
    assert len(names) == len(set(names))
    return prior, new_names, names


mode = sys.argv[1]
assert mode in ('query', 'plan')
state = read(BASE / 'controller-wip.json')
assert state['liveOwnedProcess'] is None
for path, expected in state['protectedSourceSha256'].items():
    assert digest(ROOT / path) == expected, path
prior, new_names, names = inventory()
if mode == 'query':
    text = '\n'.join('import ' + module for module in prior['sourceModules'] + MODULES)
    text += '\n\n' + '\n'.join('#print axioms ' + name for name in names) + '\n'
    (ROOT / 'lean' / (AUDIT + '.lean')).write_text(text, encoding='utf8')
else:
    query = read(WORK / (AUDIT + '.json'))
    assert query['exitCode'] == 0 and query['sourceStableDuringCompilation']
    caps, windows = {}, {}
    for module in MODULES + [AUDIT]:
        record = read(WORK / (module + '.json'))
        assert record['exitCode'] == 0 and record['sourceStableDuringCompilation']
        assert record['sourceSha256'] == digest(ROOT / 'lean' / (module + '.lean'))
        assert module == AUDIT or record['diagnosticLines'] == 0
        caps[module] = record['memoryCapMiB']
        windows[module] = 6144
    baseline = read(BASE / 'p41-reliability-audit-plan.json')['baselineReceipts'] + [PROBABILITY]
    evidence = {}
    for module, cap in caps.items():
        if cap == 2048:
            continue
        basis = module if module in ('P256ManualObservationProgram', 'P256ManualXObservation', AUDIT) else 'P256ManualXObservation'
        current = read(WORK / (module + '.json'))
        candidates = []
        for path in sorted((BASE / 'p41-producer-development').glob(basis + '-*.json')):
            failed = read(path)
            if failed.get('memoryCapMiB') != 2048 or not failed.get('exitCode'):
                continue
            if not path.with_suffix('.log').is_file() or 'memory_exception' not in path.with_suffix('.log').read_text(encoding='utf8'):
                continue
            if all(current['projectDependencySha256'].get(p) == h for p, h in failed['projectDependencySha256'].items()):
                candidates.append(path)
        assert candidates, ('Missing retained memory evidence', module)
        evidence[module] = {'kind': 'exact-source' if basis == module else 'contained-import',
            'record': candidates[0].relative_to(ROOT).as_posix()}
    plan = dict(modules=MODULES, auditModule=AUDIT, theoremNames=names,
        newTheoremNames=new_names, reusedProbabilityNames=prior['theoremNames'],
        sourceSha256=query['projectDependencySha256'], fullImportGraph=query['importGraph'],
        publicImportsIncluded=True, importGraphMatchesSourceChecks=True,
        scopeContract={'id': 'P41-R3', 'parentGate': 'R10.4d.2/P3',
            'completeP41': False, 'nativeInterpretationIncluded': False},
        baselineReceipts=baseline, internalMemoryCapsMiB=caps, windowsMemoryCapsMiB=windows,
        internalMemoryEvidence=evidence,
        memoryPolicy='Prefer M2048; M3072 retries retain exact-source or shared-import memory-failure evidence. OS envelope 6144 MiB is distinct from the Lean internal cap.',
        weightedKernelModel=True, cpuCycleOrBitComplexityClaim=False,
        logicalPayloadPerFrameBits=737, minimumCompletionAbsoluteBoundBits=521,
        completeRepresentativeCoverageRequired=True)
    (BASE / 'p41-producer-audit-plan.json').write_text(json.dumps(plan, indent=2) + '\n', encoding='utf8')
print(json.dumps(dict(mode=mode, producerModules=len(MODULES), newNames=len(new_names),
    reusedProbabilityNames=len(prior['theoremNames']), joinedNames=len(names))))
