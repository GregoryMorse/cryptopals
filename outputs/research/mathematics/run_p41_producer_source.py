"""Serial affected-source checks for the remaining P41 fault arithmetic and finite completion mathematics."""
from datetime import datetime, UTC
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[3]
LEAN = ROOT/'lean'
BASE = ROOT/'outputs/research/mathematics'
WORK = BASE/'p41-producer-source'
ACCEPTED_WORK = [BASE/'p41-reliability-source', BASE/'p41-signed-source', BASE/'p41-observation-source', BASE/'p41-legacy-source', BASE/'p41-count-source', BASE/'gcm-paper-source', BASE/'gcm-finite-source', BASE/'gcm-computed-source'] + [BASE/name for name in ['lll-parameter-source','group-prime-power-source',
    'interval-walk-source','group-curve-name-source','sign-parity-source',
    'frobenius-orbit-source','projective-parity-source','curve-paper-source']]
DEVELOPMENT = BASE/'p41-producer-development'
MODULE = sys.argv[1]
CAP = int(sys.argv[2]) if len(sys.argv)>2 else 2048
assert MODULE in ['P256KnownLogProposal', 'P256ManualObservationProgram', 'P256ManualXObservation', 'IntegerJacobianScalarMeter', 'P256BoundedPattern', 'P256ProducerMeter', 'P256ProducerRecoveryWork', 'P256StreamingRecovery', 'P256ProducerStorage', 'P256ProducerPriceExpansion', 'P256ControllerControlMeter', 'P256SignedPathValue', 'P256RepresentativeCoverage', 'AuditP41ProducerWork']
assert CAP in [2048,3072,4096]
TOOL = Path('C:/Users/Gregory/.elan/toolchains/leanprover--lean4---v4.35.0-rc3/bin/lean.exe')


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def read(path):
    return json.loads(path.read_text(encoding='utf8'))


def write(path, value):
    path.write_text(json.dumps(value,indent=2)+'\n',encoding='utf8')


(WORK/'artifacts').mkdir(parents=True,exist_ok=True)
DEVELOPMENT.mkdir(exist_ok=True)
state_path = BASE/'controller-wip.json'
state = read(state_path)
assert state['liveOwnedProcess'] is None
for path,expected in state['protectedSourceSha256'].items():
    assert digest(ROOT/path) == expected,path
pins,graph,order = {},{},[]


def visit(module):
    if module in graph:
        return
    path = LEAN.joinpath(*module.split('.')).with_suffix('.lean')
    relative = path.relative_to(ROOT).as_posix()
    assert relative not in state['protectedSourceSha256']
    pins[relative] = digest(path)
    imports = re.findall(r'^(?:public )?import ([\w.]+)',path.read_text(encoding='utf8'),re.M)
    graph[module] = imports
    for child in imports:
        if LEAN.joinpath(*child.split('.')).with_suffix('.lean').is_file():
            visit(child)
    order.append(module)


visit(MODULE)
previous = WORK/(MODULE+'.json')
if previous.exists():
    old = read(previous)
    tag = MODULE+'-'+old['sourceSha256'][:12]+'-'+str(old['compilerSeconds']).replace('.','p')
    for suffix in ['.json','.log','.lean.txt']:
        file = WORK/(MODULE+suffix)
        if file.exists():
            (DEVELOPMENT/(tag+suffix)).write_bytes(file.read_bytes())
setup = read(LEAN/'.lake/build/ir/SchoofTraceCRT.setup.json')
arts = dict(setup['importArts'])
artifact_pins = {}
baseline = read(ROOT/'docs/benchmarks/mathematics-first-proofs.json')['sourceSha256']
baseline.update(read(ROOT/'docs/benchmarks/curve-paper-scope-audit-checkpoint.json')['sourceSha256'])
baseline.update(read(ROOT/'docs/benchmarks/projective-parity-proofs.json')['sourceSha256'])
baseline.update(read(ROOT/'docs/benchmarks/frobenius-factor-count-proofs.json')['sourceSha256'])
baseline.update(read(ROOT/'docs/benchmarks/lll-parameter-full-proofs.json')['sourceSha256'])
baseline.update(read(ROOT/'docs/benchmarks/paper-scope-p25-p27-p31.json')['sourceSha256'])
baseline.update(read(ROOT/'docs/benchmarks/paper-scope-p28-p30a.json')['sourceSha256'])
baseline.update(read(ROOT/'docs/benchmarks/paper-scope-p1-p15.json')['sourceSha256'])
baseline.update(read(ROOT/'docs/benchmarks/packed-binary-window-proofs.json')['sourceSha256'])
baseline.update(read(ROOT/'docs/benchmarks/binary-elimination-proofs.json')['sourceSha256'])
baseline.update(read(ROOT/'docs/benchmarks/affine-solver-proofs.json')['sourceSha256'])
baseline.update(read(ROOT/'docs/benchmarks/gcm-computed-rank-proofs.json')['sourceSha256'])
baseline.update(read(ROOT/'docs/benchmarks/gcm-finite-controller-proofs.json')['sourceSha256'])
baseline.update(read(ROOT/'docs/benchmarks/complete-polynomial-proofs.json')['sourceSha256'])
baseline.update(read(ROOT/'docs/benchmarks/gcm-affine-completion-proofs.json')['sourceSha256'])
baseline.update(read(ROOT/'docs/benchmarks/p41-legacy-math-proofs.json')['sourceSha256'])
baseline.update(read(ROOT/'docs/benchmarks/p41-observation-math-proofs.json')['sourceSha256'])
baseline.update(read(ROOT/'docs/benchmarks/p41-signed-recovery-math-proofs.json')['sourceSha256'])
baseline.update(read(ROOT/'docs/benchmarks/p41-signed-reliability-events-proofs.json')['sourceSha256'])
# Merge public setups first; later parent setups must never overwrite
# a selected artifact's exact file group (including required private data).
for module in order:
    if module == MODULE:
        continue
    config = LEAN/'.lake/build/ir'/Path(*module.split('.')).with_suffix('.setup.json')
    if config.exists():
        arts.update(read(config)['importArts'])
for module in order:
    if module == MODULE:
        continue
    source = 'lean/'+module.replace('.','/')+'.lean'
    artifact = WORK/'artifacts'/Path(*module.split('.')).with_suffix('.olean')
    if artifact.exists():
        compiled = read(WORK/(module+'.json'))
        assert compiled['exitCode'] == 0 and compiled['sourceSha256'] == pins[source]
    else:
        assert baseline[source] == pins[source],('Unchecked prerequisite',source)
        for accepted_work in ACCEPTED_WORK:
            candidate = accepted_work/'artifacts'/Path(*module.split('.')).with_suffix('.olean')
            record = accepted_work/(module+'.json')
            if candidate.exists() and record.exists():
                compiled = read(record)
                if compiled['exitCode'] == 0 and compiled['sourceSha256'] == pins[source]:
                    artifact = candidate
                    break
        else:
            artifact = LEAN/'.lake/build/lib/lean'/Path(*module.split('.')).with_suffix('.olean')
            if not artifact.exists():
                artifact = ROOT/'outputs/research/rc4-moment/build'/Path(*module.split('.')).with_suffix('.olean')
    assert artifact.is_file(),artifact
    files = [str(artifact)]+[str(artifact)+ext for ext in ['.server','.private']
        if Path(str(artifact)+ext).is_file()]
    arts[module] = [files]
    artifact_pins.update({str(Path(p).relative_to(ROOT).as_posix()):digest(Path(p)) for p in files})
for module in ({name for name in graph[MODULE] if name.startswith('Mathlib.')} | {'Mathlib.FieldTheory.RatFunc.Luroth'}):
    artifact = LEAN/'.lake/packages/mathlib/.lake/build/lib/lean'/Path(*module.split('.')).with_suffix('.olean')
    assert artifact.is_file(),artifact
    files = [str(artifact)]+[str(artifact)+ext for ext in ['.server','.private']
        if Path(str(artifact)+ext).is_file()]
    arts[module] = [files]
    artifact_pins.update({str(Path(p).relative_to(ROOT).as_posix()):digest(Path(p)) for p in files})
setup.update(name=MODULE,importArts=arts,isModule=False)
config = WORK/(MODULE+'.setup.json')
write(config,setup)
(WORK/(MODULE+'.lean.txt')).write_bytes((LEAN/(MODULE+'.lean')).read_bytes())
state['liveOwnedProcess'] = dict(kind='P41 pure mathematics source check',module=MODULE,
    sourceSha256=pins['lean/'+MODULE+'.lean'],internalMemoryCapMiB=CAP)
write(state_path,state)
env = os.environ.copy()
env['LEAN_NUM_THREADS'] = '2'
env['LEAN_PATH'] = os.pathsep.join([str(WORK/'artifacts'),*[str(p/'artifacts') for p in ACCEPTED_WORK],str(LEAN/'.lake/build/lib/lean'),
    *map(str, sorted((LEAN/'.lake/packages').glob('*/.lake/build/lib/lean')))])
command = [str(TOOL),'-M',str(CAP),'-D','exponentiation.threshold=2048',str(LEAN/(MODULE+'.lean')),
    '--setup',str(config),'-o',str(WORK/'artifacts'/(MODULE+'.olean'))]
print(json.dumps(dict(starting=MODULE,internalMemoryCapMiB=CAP,localSources=len(pins))),flush=True)
start = time.monotonic()
result = subprocess.run(command,cwd=LEAN,env=env,capture_output=True,text=True,encoding='utf8')
seconds = round(time.monotonic()-start,3)
for path,expected in pins.items():
    assert digest(ROOT/path) == expected,('Live source changed',path)
for path,expected in artifact_pins.items():
    assert digest(ROOT/path) == expected,('Live import artifact changed',path)
log = result.stdout+result.stderr
record = dict(module=MODULE,exitCode=result.returncode,compilerSeconds=seconds,memoryCapMiB=CAP,
    sourceSha256=pins['lean/'+MODULE+'.lean'],sourceStableDuringCompilation=True,
    projectDependencySha256=pins,importGraph=graph,importedArtifactSha256=artifact_pins,
    setupSha256=digest(config),diagnosticLines=len(log.splitlines()),command=command)
write(previous,record)
(WORK/(MODULE+'.log')).write_text(log,encoding='utf8')
if result.returncode or (not MODULE.startswith('Audit') and log.strip()):
    tag = MODULE+'-'+record['sourceSha256'][:12]+'-'+str(seconds).replace('.','p')
    for suffix in ['.json','.log','.lean.txt']:
        (DEVELOPMENT/(tag+suffix)).write_bytes((WORK/(MODULE+suffix)).read_bytes())
state = read(state_path)
state['liveOwnedProcess'] = None
state['currentP41ProducerLastSourceCheck'] = record
write(state_path,state)
print(json.dumps({k:v for k,v in record.items() if k not in ['projectDependencySha256','importGraph','importedArtifactSha256','command']}),flush=True)
if log:
    print(log,flush=True)
sys.exit(result.returncode)
