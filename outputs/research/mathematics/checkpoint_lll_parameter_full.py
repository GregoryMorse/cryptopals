"""Accept the full-interval LLL control, quantitative quality and exact default specialization."""
from datetime import datetime, UTC
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
WORK = BASE+'lll-parameter-source/'
TARGET = 'docs/benchmarks/lll-parameter-full-proofs.json'
sys.path.insert(0, str(ROOT/'scripts'))
from check_proof_coverage import ALLOWED_AXIOMS, DEPENDENCIES, THEOREM, NAMESPACE, without_comments


def read(path):
    return json.loads((ROOT/path).read_text(encoding='utf8'))


def digest(path):
    return sha256((ROOT/path).read_bytes()).hexdigest()


def verify(pins):
    for path, expected in pins.items():
        assert (ROOT/path).resolve().is_relative_to(ROOT)
        assert digest(path) == expected, path


mode = sys.argv[1]
assert mode in ('finish', 'verify')
state = read(BASE+'controller-wip.json')
assert state['liveOwnedProcess'] is None
verify(state['protectedSourceSha256'])
plan = read(BASE+'lll-parameter-full-audit-plan.json')
assert plan['modules'] == ['LllParameterControl62', 'LllParameterTermination62', 'LllParameterQuantitative62', 'LllParameterQuality62', 'LllParameterDefault62']
records, memories, sources, names, evidence = {}, {}, {}, [], {}
for module in [*plan['modules'], plan['auditModule']]:
    record = records[module] = read(WORK+module+'.json')
    assert record['exitCode'] == 0 and record['sourceStableDuringCompilation']
    assert record['memoryCapMiB'] == 2048
    verify(record['projectDependencySha256'])
    for path, expected in record['projectDependencySha256'].items():
        assert path not in sources or sources[path] == expected
        sources[path] = expected
    assert digest('lean/'+module+'.lean') == record['sourceSha256']
    assert digest(WORK+module+'.lean.txt') == record['sourceSha256']
    if module != plan['auditModule']:
        assert record['diagnosticLines'] == 0
        code = without_comments((ROOT/('lean/'+module+'.lean')).read_text(encoding='utf8'))
        namespace, = NAMESPACE.findall(code)
        names.extend(namespace+'.'+m.group(1) for m in THEOREM.finditer(code))
    memory = memories[module] = read(WORK+module+'-windows-memory-3072.json')
    assert memory['exitCode'] == 0 and memory['peakJobMemoryMiB'] < 3076
    for suffix in ['.json', '.log', '.lean.txt', '-windows-memory-3072.json']:
        evidence[WORK+module+suffix] = digest(WORK+module+suffix)
assert names == plan['theoremNames'] and len(set(names)) == len(names) == 78
query = (ROOT/(WORK+plan['auditModule']+'.log')).read_text(encoding='utf8')
found = DEPENDENCIES.findall(query)
assert [name for name, _ in found] == names and not DEPENDENCIES.sub('', query).strip()
axioms = {}
for name, raw in found:
    used = {v.strip() for v in raw.split(',') if v.strip()}
    assert used <= ALLOWED_AXIOMS
    axioms[name] = sorted(used)
assert not set(sources).intersection(state['protectedSourceSha256'])
for path in sources:
    assert not re.search(r'\b(?:sorry|admit|axiom)\b', without_comments((ROOT/path).read_text(encoding='utf8')))
baseline = 'docs/benchmarks/mathematics-first-proofs.json'
known = read(baseline)
assert known['passed']
new_sources = {'lean/'+m+'.lean' for m in [*plan['modules'], plan['auditModule']]}
prerequisites = {p: h for p, h in sources.items() if p not in new_sources}
assert all(known['sourceSha256'][p] == h for p, h in prerequisites.items())
development = {p.relative_to(ROOT).as_posix(): digest(p.relative_to(ROOT).as_posix())
    for p in sorted((ROOT/(BASE+'lll-parameter-development')).iterdir())
    if p.is_file() and any(p.name.startswith(m+'-') for m in [*plan['modules'], plan['auditModule']])}
for path in development:
    if path.endswith('.json') and 'windows-memory' not in path:
        assert digest(path[:-5]+'.lean.txt') == read(path)['sourceSha256']
lower = {p: read(p) for p in development if p.endswith('.json') and 'windows-memory-2048' in p}
assert any(v['exitCode'] != 0 and v['peakJobMemoryMiB'] >= 2047 for v in lower.values())
primary = BASE+'lll-parameter-primary-review.json'
review = read(primary)
assert review['temporaryPrimaryAndRenderedEvidenceRemoved']
assert all(not (ROOT/p).exists() for p in review['removedEvidenceSha256'])
retained = [primary, BASE+'lll-parameter-full-audit-plan.json',
    BASE+'run_lll_parameter_source.py', BASE+'run_lll_parameter_with_os_cap.py',
    BASE+'checkpoint_lll_parameter_full.py', 'docs/LLL_PARAMETER_THEORY_WORK.md']
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, pureMathematicsOnly=True,
    theoremNames=names, checkedExactNames=78, sourceModules=plan['modules'], sourceSha256=sources,
    axiomDependencies=axioms, sourceChecks=records, windowsMemoryChecks=memories,
    selectedPrerequisiteSourceSha256=prerequisites, baselineReceiptSha256={baseline: digest(baseline)},
    sourceCheckEvidenceSha256=evidence, developmentEvidenceSha256=development,
    lowerCapFailureEvidence=lower, retainedEvidenceSha256={p: digest(p) for p in retained},
    finalSourceCompilerSeconds=round(sum(records[m]['compilerSeconds'] for m in plan['modules']), 3),
    finalExactNameQueryCompilerSeconds=records[plan['auditModule']]['compilerSeconds'],
    generalDomains='Every independent finite rectangular integer basis and every rational 1/4 < delta < 1. Empty input included. Initialization and actual source-shaped execution are constructed.',
    actualParameterizedControlProved=True, totalCompletionProved=True, reducedOutputProved=True,
    latticePreservationProved=True, defaultIterationIdentified=True,
    completeDefaultExecutionSpecialization=True, quantitativeParameterQualityComplete=True,
    completeP36R1_1=True, completeP36R1_2=True, completeP36R1_3=True, completeP36R1=True, completeR104c3=False,
    freshLiteralNameQuery=True, freshCombinedSourceBuild=False, publishedCombinedBaseline=8691,
    nativeCodeChanged=False, nativeCodeExecuted=False,
    reservedSourceSha256=state['protectedSourceSha256'],
    toolchainConfigurationSha256={p: digest(p) for p in ['lean/lean-toolchain', 'lean/lakefile.toml', 'lean/lake-manifest.json']},
    nextMathematicalAction='R10.4c.3/L1-L3: finish P32-P36 primary-result, exact declaration/domain, sign/readout and probability-premise mapping; the full-parameter P36-R1 repair is complete.',
    completeMathematics=False, completeGoal=False)
if mode == 'finish':
    (ROOT/TARGET).write_text(json.dumps(receipt, indent=2)+'\n', encoding='utf8')
else:
    saved = read(TARGET)
    receipt['recordedAtUtc'] = saved['recordedAtUtc']
    assert receipt == saved
print(json.dumps(dict(passed=True, verified=mode=='verify', exactNames=78,
    completeP36R1_1=True, completeP36R1_2=True, completeR104c3=False, completeGoal=False)))
