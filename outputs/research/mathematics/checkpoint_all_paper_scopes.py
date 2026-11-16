"""Join exactly 43 accepted mathematical paper subsets; no native routes."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

ROOT=Path(__file__).resolve().parents[3]
BASE='outputs/research/mathematics/'
TARGET='docs/benchmarks/paper-scope-all-43.json'
DOC='docs/PAPER_SCOPE_ALL_43.md'
sys.path.insert(0,str(ROOT/'scripts'))
from check_proof_coverage import ALLOWED_AXIOMS, without_comments


def read(path):return json.loads((ROOT/path).read_text(encoding='utf8'))
def digest(path):return sha256((ROOT/path).read_bytes()).hexdigest()
def verify(pins):
    for path,expected in pins.items():
        assert (ROOT/path).resolve().is_relative_to(ROOT)
        assert digest(path)==expected,path


mode=sys.argv[1]
assert mode in ['finish','verify']
state=read(BASE+'controller-wip.json')
assert state['liveOwnedProcess'] is None
verify(state['protectedSourceSha256'])
spec=[
    ('paper-scope-p1-p15','completeR104a',15,62),
    ('paper-scope-p16-p24','completeR104b',9,68),
    ('paper-scope-p25-p36','completeR104c',13,79),
    ('paper-scope-p37-p41','completeR104d',6,47),
]
sources,axioms,graph,bundles,rows,components,pins,provenance={},{},{},[],[],{},{},{}
supporting_names={}
paper_text=(ROOT/'docs/RESEARCH_PAPERS.md').read_text(encoding='utf8')
scope_text={}
declaration_cache={}
for stem,flag,paper_count,bundle_count in spec:
    path='docs/benchmarks/'+stem+'.json'
    component=components[path]=read(path)
    assert component['passed'] and component[flag] and not component['completeGoal']
    assert component['pureMathematicsOnly'] and not component['freshCombinedSourceBuild']
    assert component['reservedSourceSha256']==state['protectedSourceSha256']
    assert len(component['paperIds'])==len(component['rows'])==paper_count
    assert [r['paperId'] for r in component['rows']]==component['paperIds']
    assert all(r['mathematicalScopeAccepted'] for r in component['rows'])
    assert not set(component['sourceSha256']).intersection(state['protectedSourceSha256'])
    verify(component['sourceSha256'])
    for key in ['retainedEvidenceSha256','sourceCheckEvidenceSha256','sourceEvidenceSha256',
                'queryEvidenceSha256','querySourceSha256','developmentEvidenceSha256',
                'componentReceiptSha256','toolchainConfigurationSha256']:
        verify(component.get(key,{}))
    pins[path]=digest(path)
    for source,expected in component['sourceSha256'].items():
        assert source not in sources or sources[source]==expected,source
        sources[source]=expected
    for name,used in component['axiomDependencies'].items():
        assert set(used)<=ALLOWED_AXIOMS,(name,used)
        assert name not in axioms or set(axioms[name])==set(used),name
        axioms[name]=sorted(used)
        provenance.setdefault(name,[]).append(path)
    for module,imports in component.get('importGraph',component.get('projectImportGraph',{})).items():
        assert module not in graph or graph[module]==imports,module
        graph[module]=imports
    if isinstance(component['resultBundles'],int):
        normalized=[]
        for row in component['rows']:
            for bundle in row['resultBundles']:
                chosen=set(bundle['theoremNames'])
                normalized.append(dict(**bundle,paperId=row['paperId'],
                    primaryLocations=[row['reviewedSections']],
                    domain=row['probabilityAndDomainReview'],law=row['probabilityAndDomainReview'],
                    claim=row['manualRouteReview'],boundary=row['errataDisposition'],
                    costUnits='The exact accepted theorem/source model and probability/domain review; no additional paper average or native runtime claim.',
                    exactDeclarations=[d for d in row['exactDeclarations'] if d['name'] in chosen],
                    mathematicalScopeAccepted=True))
    else:
        normalized=[dict(bundle,costUnits=bundle.get('costUnits') or
            'Use only the exact count/weight/work units in the selected checked declarations. No additional runtime, asymptotic or paper-average cost theorem is asserted by normalization.')
            for bundle in component['resultBundles']]
    assert len(normalized)==bundle_count
    mapped=set()
    for bundle in normalized:
        assert bundle['paperId'] in component['paperIds']
        assert bundle['mathematicalScopeAccepted'],bundle['id']
        assert bundle['theoremNames'] and len(bundle['theoremNames'])==len(set(bundle['theoremNames']))
        assert all(bundle[k] for k in ['claim','domain','law','costUnits','boundary'])
        assert set(d['name'] for d in bundle['exactDeclarations'])==set(bundle['theoremNames']),bundle['id']
        for d in bundle['exactDeclarations']:
            name,source=d['name'],d['source']
            assert name in component['axiomDependencies']
            assert d['sourceSha256']==component['sourceSha256'][source]
            declaration=d.get('exactDeclarationBlock',d.get('exactDeclaration'))
            expected=d.get('declarationBlockSha256',d.get('declarationSha256'))
            assert declaration and sha256(declaration.encode()).hexdigest()==expected,(bundle['id'],name)
            if source not in declaration_cache:
                declaration_cache[source]=(ROOT/source).read_text(encoding='utf8')
            actual=declaration_cache[source]
            assert declaration in actual,(bundle['id'],name)
            if 'line' in d:assert actual[:actual.index(declaration)].count('\n')+1==d['line']
            if 'axiomDependencies' in d:assert set(d['axiomDependencies'])==set(component['axiomDependencies'][name])
            mapped.add(name)
        bundles.append(dict(**bundle,scopePartitionReceipt=path))
    assert mapped<=set(component['theoremNames']),('Unaccepted result names',stem)
    # Earlier paper maps deliberately retain their whole checked helper
    # corpus as well as the result endpoints assigned to bundles. Keep both
    # inventories without treating a helper as an extra paper result.
    supporting_names[path]=sorted(set(component['theoremNames'])-mapped)
    for row in component['rows']:
        paper=row['paperId']
        heading,scope=re.findall(r'^### ('+paper+r' [^\n]*)\n(.*?)(?=^### |^## |\Z)',paper_text,re.M|re.S)[0]
        full='### '+heading+'\n'+scope
        scope_text[paper]=sha256(full.encode()).hexdigest()
        if paper in component.get('scopeTextSha256',{}):assert scope_text[paper]==component['scopeTextSha256'][paper],paper
        bundle_ids=[b['id'] for b in normalized if b['paperId']==paper]
        assert bundle_ids==[b['id'] for b in row['resultBundles']] if 'resultBundles' in row else bundle_ids==row['resultBundleIds']
        rows.append(dict(paperId=paper,title=heading[len(paper):].strip(),
            resultBundleIds=bundle_ids,mathematicalScopeAccepted=True,acceptedByReceipt=path,
            acceptedPartitionRow=row,sourceAndLawBoundaryRetained=True,
            wholeOriginalPaperFormalizationClaimed=False))

expected=['P'+str(i) for i in range(1,31)]+['P30a']+['P'+str(i) for i in range(31,41)]+['P40a','P41']
assert len(rows)==len({r['paperId'] for r in rows})==43
assert [r['paperId'] for r in rows]==expected
assert len(bundles)==len({b['id'] for b in bundles})==256
result_names=sorted({n for b in bundles for n in b['theoremNames']})
names=sorted(axioms)
assert set(result_names)|{n for group in supporting_names.values() for n in group}==set(names)
# Existing exact-source import graphs are retained. Parse only previously
# unregistered edges; final full-source reparse/build remains R11's gate.
for source in sorted(sources):
    assert source.startswith('lean/') and source.endswith('.lean'),source
    module=source[5:-5].replace('/','.')
    if module not in graph:
        code=without_comments(declaration_cache.get(source) or (ROOT/source).read_text(encoding='utf8'))
        assert not re.search(r'\b(?:sorry|admit|axiom)\b',code),source
        imports=[]
        for line in code.splitlines():
            header=re.match(r'^(?:public )?import ([\w.]+)\s*$',line)
            if header:
                child=header[1]
                if (ROOT/('lean/'+child.replace('.','/')+'.lean')).is_file():imports.append(child)
            elif re.search(r'\bimport\b',line):raise AssertionError(('Unsupported import header',source,line))
        graph[module]=imports
    assert all('lean/'+child.replace('.','/')+'.lean' in sources for child in graph[module]),module
assert set(graph)=={p[5:-5].replace('/','.') for p in sources}

lines=['# Complete 43-paper mathematical scope ledger','',
    'R10.4e.1 joins exactly the four accepted scope partitions: **15+9+13+6=43**.',
    f'Its **256 result bundles** directly map **{len(result_names)} distinct names**.',
    f'The complete accepted result/supporting corpus has **{len(names)} checked names** over **{len(sources)} pinned sources**.',
    'This is a checked receipt union, not a fresh combined source/name build.',
    'The published baseline remains 8691 until R11.','',
    '| Paper | Required accepted subset | Bundles | Partition |',
    '| --- | --- | ---: | --- |']
for row in rows:
    title=row['title'].lstrip('\u2014\u2013- ')
    lines.append(f'| {row["paperId"]} | {title} | {len(row["resultBundleIds"])} | [{Path(row["acceptedByReceipt"]).stem}](benchmarks/{Path(row["acceptedByReceipt"]).name}) |')
lines.extend(['',
    'The [machine-readable ledger](benchmarks/paper-scope-all-43.json) retains each original',
    'accepted row, exact declaration, source/hash, domain, law, cost model and interpretation boundary.',
    'An accepted subset does not claim the entire original paper, every security reduction,',
    'or every unrelated algorithm. In particular context/transfer rows P33/P35 retain',
    'their original theorem-transfer limitations.','',
    'Wang/Naito condition corrections and source modifications, conditional RC4 population',
    'laws, complete Schoof/SEA domains and supported cost exponents, sign/LLL separation,',
    'complete GCM/factorization controllers and conditional signed-fault recovery retain',
    'their accepted qualifications. No sampling experiment or paper mean is promoted to',
    'an unconditional probability theorem. No required mathematical proof is delegated',
    'as native protocol interpretation.','',
    'This gate covers paper subsets only. The exactly 66 challenge-domain/whole-failure',
    'rows, cross-ledger errata reconciliation, A6e.2 and the fresh combined publication',
    'remain separate required exits. The full 1-66 goal remains active.','',
    '```text','python -X utf8 outputs/research/mathematics/checkpoint_all_paper_scopes.py verify','```',''])
document='\n'.join(lines)
if mode=='finish':(ROOT/DOC).write_text(document,encoding='utf8')
else:assert (ROOT/DOC).read_text(encoding='utf8')==document
retained=[BASE+'checkpoint_all_paper_scopes.py',DOC]
receipt=dict(recordedAtUtc=datetime.now(UTC).isoformat(),passed=True,pureMathematicsOnly=True,
    paperIds=expected,paperCount=43,rows=rows,resultBundles=bundles,resultBundleCount=256,
    theoremNames=names,checkedReceiptUnionNames=len(names),axiomDependencies=axioms,
    resultMappedTheoremNames=result_names,resultMappedExactEndpointCount=len(result_names),
    supportingExactNamesByPartition=supporting_names,
    sourceSha256=sources,importGraph=graph,sourceNameProvenance=provenance,
    componentReceiptSha256=pins,scopeTextSha256=scope_text,
    retainedEvidenceSha256={p:digest(p) for p in retained},standardAxiomAuditPassed=True,
    allRequiredPaperSubsetsAccepted=True,allActualDomainsLawsCostAndErrataBoundariesRetained=True,
    wholeOriginalPapersOrSecurityReductionsClaimed=False,
    allPaperProbabilityLawsUnconditional=False,allHostRecoveryBudgetsDischarged=False,
    reservedSourceSha256=state['protectedSourceSha256'],nativeCodeChanged=False,nativeCodeExecuted=False,
    freshCombinedSourceBuild=False,publishedCombinedBaseline=8691,
    completeR104e1=True,completeR104e=False,completeA6e2=False,completeMathematics=False,completeGoal=False,
    nextExecutionTask='R10.4e.2')
if mode=='finish':(ROOT/TARGET).write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8')
else:
    saved=read(TARGET);receipt['recordedAtUtc']=saved['recordedAtUtc'];assert saved==receipt
print(json.dumps(dict(passed=True,verified=mode=='verify',paperIds=43,bundles=256,
    checkedReceiptUnionNames=len(names),sourceClosure=len(sources),completeR104e1=True,
    nextTask='R10.4e.2',completeGoal=False)))
