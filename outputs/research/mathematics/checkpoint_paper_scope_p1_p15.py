"""Accept the result-level P1-P15 mathematical scope against actual source/query evidence."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
WORK = 'outputs/research/mathematics/'
CHECKS = WORK+'paper-p1-p15-source/'
TARGET = 'docs/benchmarks/paper-scope-p1-p15.json'
sys.path.insert(0,str(ROOT/'scripts'))
from build_lean_serial import dependency_order
from check_proof_coverage import ALLOWED_AXIOMS, DEPENDENCIES


def read(path):
    return json.loads((ROOT/path).read_text(encoding='utf8'))


def digest(path):
    return sha256((ROOT/path).read_bytes()).hexdigest()


def verify(pins):
    for path,value in pins.items():
        assert digest(path)==value,path


mode = sys.argv[1]
assert mode in ('finish','verify')
draft_path = WORK+'paper-scope-p1-p15-result-draft.json'
review_path = WORK+'paper-scope-p1-p15-review.json'
draft, review = read(draft_path),read(review_path)
expected = ['P'+str(i) for i in range(1,16)]
assert draft['paperIds']==expected==[row['paperId'] for row in review['rows']]
assert draft['draftOnly'] and not draft['paperCoverageAccepted']
verify(draft['sourceSha256'])
verify(review['nativeSourceSha256'])
component_paths = ['docs/benchmarks/'+name+'.json' for name in [
    'foundational-paper-source-checkpoint','lzss-program-source-checkpoint',
    'compression-beam-source-checkpoint','mt-clone-observation-source-checkpoint',
    'integer-newton-source-checkpoint']]
known,owner = {},{}
for path in component_paths:
    component = read(path)
    assert component['passed'] and not component['completeGoal']
    for source,value in (component['sourceSha256']|component.get('prerequisiteSourceSha256',{})).items():
        if source in known:
            assert known[source]==value,source
        known[source],owner[source] = value,path
reserved = read(component_paths[0])['reservedSourceSha256']
verify(reserved)
configuration = read(component_paths[0])['toolchainConfigurationSha256']
verify(configuration)
assert not set(review['nativeSourceSha256'])&set(reserved)
roots = [Path(path).stem for path in draft['sourceSha256']]
order,graph = dependency_order(roots)
assert 'SubgroupHost57' not in order
source_pins,source_records,source_evidence = {},{},{}
for module in order:
    path = 'lean/'+module+'.lean'
    assert path in known and known[path]==digest(path),path
    source_pins[path] = known[path]
    record = read(CHECKS+module+'.json')
    assert record['exitCode']==record['diagnosticLines']==0,module
    assert record['sourceSha256']==known[path] and record['sourceStableDuringCompilation']
    assert record['memoryCapMiB']==2048
    source_records[module] = record
    for extension in ['.json','.log']:
        source_evidence[CHECKS+module+extension]=digest(CHECKS+module+extension)

paper_text = (ROOT/'docs/RESEARCH_PAPERS.md').read_text(encoding='utf8')
paper_rows,query_evidence,query_records,axioms,query_sources = [],{},{},{},{}
all_names=[]
for i,(row,reviewed) in enumerate(zip(draft['rows'],review['rows'],strict=True),1):
    paper = 'P'+str(i)
    assert row['paperId']==reviewed['paperId']==paper
    scope, = re.findall(r'^### '+paper+r' [^\n]*\n.*?(?=^### |^## |\Z)',paper_text,re.M|re.S)
    assert sha256(scope.encode('utf8')).hexdigest()==row['scopeTextSha256'],paper
    assert reviewed['mathematicalScopeReviewCompleted'] and not reviewed['nativeCodeExecuted']
    assert all(reviewed[key] for key in ['reviewedSections','verifiedPrimarySources','manualRouteReview',
        'probabilityAndDomainReview','errataDisposition','resultBundles'])
    assert reviewed['manualRoutes'] or reviewed['protectedNativeInterpretationDelegated']
    names=[entry['name'] for entry in row['candidateEndpoints']]
    mapped=[name for group in reviewed['resultBundles'] for name in group['theoremNames']]
    assert mapped==names
    modules=list(dict.fromkeys(Path(entry['source']).stem for entry in row['candidateEndpoints']))
    query_name='AuditPaperScopeP1P15P'+str(i).zfill(2)
    query_path='lean/'+query_name+'.lean'
    expected_query=''.join('import '+m+'\n' for m in modules)+'\n'+''.join('#print axioms '+n+'\n' for n in names)
    assert (ROOT/query_path).read_text(encoding='utf8')==expected_query
    query_sources[query_path]=digest(query_path)
    query = read(CHECKS+query_name+'.json')
    assert query['exitCode']==0 and query['sourceStableDuringCompilation']
    assert query['sourceSha256']==query_sources[query_path] and query['memoryCapMiB']==2048
    verify({'lean/'+m+'.lean':value for m,value in query['projectDependencySha256'].items()})
    successful=[]
    for cap in [2048,3072,4096]:
        path=CHECKS+query_name+'-windows-memory-'+str(cap)+'.json'
        if (ROOT/path).exists() and read(path)['exitCode']==0:
            successful.append(path)
    assert len(successful)==1,query_name
    memory=read(successful[0])
    cap=memory['windowsJobMemoryCapMiB']
    assert memory['peakJobMemoryMiB']<cap+4
    if cap>2048:
        smaller=read(CHECKS+query_name+'-windows-memory-'+str(2048 if cap==3072 else 3072)+'.json')
        assert smaller['exitCode']!=0 and smaller['peakJobMemoryMiB']>=smaller['windowsJobMemoryCapMiB']-8
    log=(ROOT/(CHECKS+query_name+'.log')).read_text(encoding='utf8')
    found=DEPENDENCIES.findall(log)
    assert [n for n,_ in found]==names and not DEPENDENCIES.sub('',log).strip()
    for name,raw in found:
        dependencies=set(re.findall(r'[A-Za-z_][A-Za-z0-9_.]*',raw))
        assert dependencies<=ALLOWED_AXIOMS,(name,dependencies)
        axioms[name]=sorted(dependencies)
    for path in [CHECKS+query_name+'.json',CHECKS+query_name+'.log',successful[0]]:
        query_evidence[path]=digest(path)
    for endpoint in row['candidateEndpoints']:
        assert endpoint['sourceSha256']==source_pins[endpoint['source']]
        assert endpoint['exactDeclaration'] in (ROOT/endpoint['source']).read_text(encoding='utf8')
        assert endpoint['declarationSha256']==sha256(endpoint['exactDeclaration'].encode('utf8')).hexdigest()
    all_names+=names
    query_records[query_name]=dict(compiler=query,windowsMemory=memory)
    paper_rows.append(dict(**reviewed,mathematicalScopeAccepted=True,
        exactDeclarations=row['candidateEndpoints'],scopeTextSha256=row['scopeTextSha256'],
        domainAndBoundary=row['domainAndBoundary'],resultScope=row['resultToAudit'],
        evidenceReceiptBySource={entry['source']:owner[entry['source']] for entry in row['candidateEndpoints']},
        exactNameQuery=query_name,allNamedAxiomsStandard=True))
assert len(all_names)==len(set(all_names))==187
assert sum(len(r['resultBundles']) for r in paper_rows)==62
retained=[draft_path,review_path,'lean/AuditPaperScopeP1P15.lean',
    WORK+'paper-scope-domain-review-draft.md',*[WORK+name for name in [
    'prepare_foundational_scope_draft.py','prepare_paper_scope_review.py',
    'checkpoint_paper_scope_p1_p15.py','run_paper_scope_source.py',
    'run_paper_scope_with_os_cap.py','run_paper_scope_queries.py']]]
if mode=='finish':
    development={p.relative_to(ROOT).as_posix():digest(p.relative_to(ROOT).as_posix())
        for p in sorted((ROOT/WORK/'paper-scope-development').glob('*')) if p.is_file()}
else:
    development=read(TARGET)['developmentEvidenceSha256']
verify(development)
receipt=dict(recordedAtUtc=datetime.now(UTC).isoformat(),passed=True,pureMathematicsOnly=True,
    paperIds=expected,rows=paper_rows,resultBundles=62,theorems=187,theoremNames=all_names,
    sourceSha256=source_pins,selectedSourceFiles=len(roots),projectSourceClosure=len(order),
    projectImportGraph=graph,componentReceiptSha256={p:digest(p) for p in component_paths},
    reusedExactHashSourceChecks=source_records,sourceEvidenceSha256=source_evidence,
    exactNameQueries=query_records,axiomDependencies=axioms,querySourceSha256=query_sources,
    queryEvidenceSha256=query_evidence,queryCompilerSeconds=round(sum(q['compiler']['seconds'] for q in query_records.values()),3),
    retainedEvidenceSha256={p:digest(p) for p in retained},developmentEvidenceSha256=development,
    nativeSourceSha256=review['nativeSourceSha256'],reservedSourceSha256=reserved,
    toolchainConfigurationSha256=configuration,
    freshPartitionedExactNameQueries=True,freshCombinedSourceBuild=False,
    nativeCodeChanged=False,nativeCodeExecuted=False,protectedNativeInterpretationStillDelegated=True,
    allPaperProbabilityLawsUnconditional=False,allHostRecoveryBudgetsDischarged=False,
    completeR104a=True,completeR104b=False,completeA6e2=False,completeMathematics=False,completeGoal=False,
    nextExecutionRound='R10.4b',nextExecutionTask='R10.4b.1',
    sourceCheckpointCommit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip())
if mode=='finish':
    (ROOT/TARGET).write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8')
else:
    saved=read(TARGET)
    for key in ['recordedAtUtc','sourceCheckpointCommit']:
        receipt[key]=saved[key]
    assert receipt==saved
print(json.dumps(dict(passed=True,verified=mode=='verify',papers=15,resultBundles=62,
    theorems=187,sourceClosure=len(order),queryCompilerSeconds=receipt['queryCompilerSeconds'],
    completeR104a=True,completeGoal=False)))
