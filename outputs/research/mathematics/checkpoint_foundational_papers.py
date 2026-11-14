"""Retain the foundational source build and P1 addition; not the P1-P15 exit."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
WORK = 'outputs/research/mathematics/paper-p1-p15-source/'
RECEIPT = 'docs/benchmarks/foundational-paper-source-checkpoint.json'
PRIOR = 'docs/benchmarks/sea-complexity-source-checkpoint.json'
MODULE = 'PaddingOracleQueryBound'
AUDIT = 'AuditPaddingOracleQueryBound'
sys.path.insert(0, str(ROOT / 'scripts'))
from check_proof_coverage import ALLOWED_AXIOMS, DEPENDENCIES
from build_lean_serial import dependency_order


def read(path):
    return json.loads((ROOT / path).read_text(encoding='utf8'))


def digest(path):
    return sha256((ROOT / path).read_bytes()).hexdigest()


def write(path, value):
    (ROOT / path).write_text(json.dumps(value, indent=2) + '\n', encoding='utf8')


def inspect():
    completed, frozen = read(WORK + 'complete.json'), read(WORK + 'frozen.json')
    plan = read('outputs/research/mathematics/paper-p1-p15-root-plan.json')
    order, dependencies = dependency_order(plan['roots'])
    assert completed['passed'] and completed['freshSourceBuild']
    assert completed['protectedExcluded'] and 'SubgroupHost57' not in order
    assert completed['roots'] == frozen['roots'] == plan['roots']
    assert completed['modules'] == frozen['order'] == order
    assert frozen['dependencies'] == dependencies
    assert completed['sourceSha256'] == frozen['sourceSha256']
    pins, evidence = {}, {}
    for module, expected in frozen['sourceSha256'].items():
        path = 'lean/' + module.replace('.', '/') + '.lean'
        assert digest(path) == expected, path
        pins[path] = expected
        record = read(WORK + module + '.json')
        assert record == completed['sourceCompilation'][module]
        assert record['sourceSha256'] == expected and record['sourceStableDuringCompilation']
        assert record['exitCode'] == record['diagnosticLines'] == 0
        assert record['memoryCapMiB'] == 2048, ('Reassess receipt if a retry is needed', module)
        for suffix in ('.json', '.log'):
            evidence[WORK + module + suffix] = digest(WORK + module + suffix)
    prior = read(PRIOR)
    assert prior['passed'] and prior['completeR103'] and not prior['completeGoal']
    for field in ['reservedSourceSha256', 'toolchainConfigurationSha256']:
        for path, expected in prior[field].items():
            assert digest(path) == expected, path
    names = re.findall(r'^theorem (\w+)', (ROOT / ('lean/' + MODULE + '.lean')).read_text(encoding='utf8'), re.M)
    names = ['Cryptopals.' + MODULE + '.' + name for name in names]
    assert len(names) == len(set(names)) == 11
    audit_source = 'import ' + MODULE + '\n\n' + ''.join('#print axioms ' + name + '\n' for name in names)
    return completed, prior, pins, evidence, names, audit_source


def main():
    mode = sys.argv[1]
    assert mode in ('prepare', 'query', 'finish', 'verify')
    completed, prior, pins, evidence, names, source = inspect()
    audit_path = 'lean/' + AUDIT + '.lean'
    if mode == 'prepare':
        (ROOT / audit_path).write_text(source, encoding='utf8')
        print(json.dumps(dict(prepared=True, projectSources=len(pins), newEndpoints=len(names))))
        return
    assert (ROOT / audit_path).read_text(encoding='utf8') == source
    if mode == 'query':
        controller = runpy.run_path(str(ROOT / 'outputs/research/mathematics/run_foundational_paper_sources.py'))
        record, log = controller['compile_one'](AUDIT, 2048, {AUDIT: digest(audit_path)})
        assert record['exitCode'] == 0, log
        write(WORK + 'live.json', dict(state='terminal', passed=True, query=AUDIT))
        print(json.dumps(dict(queryPassed=True, seconds=record['seconds'])))
        return
    query = read(WORK + AUDIT + '.json')
    assert query['exitCode'] == 0 and query['sourceStableDuringCompilation']
    assert query['sourceSha256'] == digest(audit_path) and query['memoryCapMiB'] == 2048
    log = (ROOT / (WORK + AUDIT + '.log')).read_text(encoding='utf8')
    found = DEPENDENCIES.findall(log)
    assert [name for name, _ in found] == names and not DEPENDENCIES.sub('', log).strip()
    axioms = {}
    for name, raw in found:
        dependencies = set(re.findall(r'[A-Za-z_][A-Za-z0-9_.]*', raw))
        assert dependencies <= ALLOWED_AXIOMS, (name, dependencies)
        axioms[name] = sorted(dependencies)
    retained = [WORK + file for file in ('complete.json', 'frozen.json', AUDIT + '.json', AUDIT + '.log')]
    retained += ['outputs/research/mathematics/' + file for file in (
        'paper-p1-p15-root-plan.json', 'run_foundational_paper_sources.py',
        'checkpoint_foundational_papers.py', 'paper-p1-p15-freshness.json', 'paper-p1-p15-freshness.log')]
    retained += ['scripts/build_lean_serial.py', 'scripts/check_proof_coverage.py', audit_path]
    development = sorted((ROOT / 'outputs/research/mathematics').glob('paper-p1-query-*-development.*'))
    record = dict(
        recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, pureMathematicsOnly=True,
        toolchain='leanprover/lean4:v4.35.0-rc3',
        projectSources=len(pins), projectRoots=len(completed['roots']),
        sourceSha256=pins, sourceCheckEvidenceSha256=evidence,
        sourceCompilation=completed['sourceCompilation'],
        retainedEvidenceSha256={path: digest(path) for path in retained},
        developmentEvidenceSha256={path.relative_to(ROOT).as_posix(): sha256(path.read_bytes()).hexdigest()
                                   for path in development},
        reservedSourceSha256=prior['reservedSourceSha256'],
        toolchainConfigurationSha256=prior['toolchainConfigurationSha256'],
        freshProjectSourceBuild=True, freshCombinedSourceBuild=False,
        externalLibraryArtifactsReused=True,
        extraCompilerArguments=['-D', 'exponentiation.threshold=2048'],
        sourceCompilerSeconds=round(sum(item['seconds'] for item in completed['sourceCompilation'].values()), 3),
        sourceMemoryCapMiB=2048, theorems=len(names), theoremNames=names,
        exactNameAxiomQuery=query, axiomDependencies=axioms,
        newProofModule=MODULE, newProofClaim='Exact collected-match uniqueness and at most 4352 oracle queries per AES block, with full CBC recovery under the modeled stable oracle.',
        sourceCheckpointCommit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
        nativeCodeChanged=False, nativeCodeExecuted=False,
        completeR104a=False, completeA6e2=False, completeMathematics=False, completeGoal=False,
        outstanding='P1-P15 result manifest; actual LZSS and bounded beam mathematics; no all-paper coverage claim.',
        notes=['The no-build Lake probe was stale at five frontiers, not a mathematical failure.',
               'Fresh isolated project sources replace those stale artifacts; the canonical Lake cache was not changed.',
               'The threshold flag suppresses two default-threshold exponent warnings without editing existing proof sources.',
               'Only the eleven new P1 endpoints have a fresh exact-name query in this component.',
               'The final combined source/axiom publication remains R11.'],
    )
    if mode == 'finish':
        write(RECEIPT, record)
    else:
        prior_receipt = read(RECEIPT)
        for key in ['recordedAtUtc', 'sourceCheckpointCommit']:
            record[key] = prior_receipt[key]
        assert record == prior_receipt
    print(json.dumps(dict(passed=True, verified=mode == 'verify', projectSources=len(pins),
                         projectRoots=len(completed['roots']), newEndpoints=len(names),
                         sourceCompilerSeconds=record['sourceCompilerSeconds'], completeR104a=False)))


if __name__ == '__main__':
    main()
