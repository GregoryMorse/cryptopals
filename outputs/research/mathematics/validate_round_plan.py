from hashlib import sha256
import json
from pathlib import Path
import re
from decimal import Decimal

root=Path.cwd()
state=json.loads((root/'outputs/research/mathematics/controller-wip.json').read_text(encoding='utf8'))
plan=(root/'docs/PURE_MATH_ROUNDS.md').read_text(encoding='utf8')
table=plan.split('## Exact remaining execution rounds',1)[1].split('The paper coverage partition',1)[0]
ids=re.findall(r'^\| (R[0-9][^ |]*) \|',table,re.M)
assert len(ids)==len(set(ids))==state['remainingExecutionRounds'] and ids==state['executionRoundIds']
forecast=plan.split('## Forecast, execution intensity and change control',1)[1].split('| **Total** |',1)[0]
forecast_ids=re.findall(r'^\| (R[0-9][^ |]*) \|',forecast,re.M)
assert ids==forecast_ids
for index,item in enumerate(ids):
    match=re.search(r'^### '+re.escape(item)+r' [^\n]*\n(.*?)(?=^### |^## |\Z)',plan,re.M|re.S)
    assert match,item
    card=match.group(1)
    for field in ['Dependency','Deliverable','Validation','Evidence','Next']:
        assert len(re.findall(r'^\*\*'+field+r':\*\* .+',card,re.M))==1,(item,field)
    for step in range(1,5):
        assert re.search(r'^'+str(step)+r'\. ',card,re.M),(item,step)
    if index+1<len(ids):
        assert '**Next:** '+ids[index+1]+'.' in card,(item,'next')
allowances=re.findall(r'^\| R[^ |]* \| ([0-9.]+)–([0-9.]+)(?: plus build)? \|',forecast,re.M)
assert len(allowances)==len(ids)
totals=[sum(Decimal(row[column]) for row in allowances) for column in range(2)]
assert list(map(float,totals))==state['provisionalFocusedHours']
assert '| **Total** | **'+format(totals[0].normalize(),'f')+'–'+format(totals[1].normalize(),'f')+' plus build waits**' in plan
papers=re.findall(r'^### (P\d+a?) ',(root/'docs/RESEARCH_PAPERS.md').read_text(encoding='utf8'),re.M)
assert len(papers)==len(set(papers))==43 and set(papers)==set(state['paperInventoryIds'])
assert sha256((root/'docs/PURE_MATH_ROUNDS.md').read_bytes()).hexdigest()==state['planSha256']
for file in ['PURE_MATH_ROUNDS','PURE_MATH_NEXT','SEA_CONTROLLER_WORK','SEA_CONTROLLER_TOTAL_WORK','SCHOOF_ODD_SELECTOR_WORK']:
    path=root/'docs'/(file+'.md')
    for link in re.findall(r'\]\(([^)]+)\)',path.read_text(encoding='utf8')):
        if not re.match(r'https?://',link) and not link.startswith('#'):
            assert (path.parent/link.split('#')[0]).exists(),(file,link)
assert state['liveOwnedProcess'] is None
status=json.loads((root/'docs/benchmarks/pure-math-work-unit-status.json').read_text(encoding='utf8'))
assert status['roundIds']==ids
assert state['registeredExecutionWorkUnits']==status['registeredWorkUnits']
assert state['remainingExecutionWorkUnits']==status['remainingWorkUnits']
assert state['completedWithinCurrentRoundTasks']==[row['task'] for row in status['workUnits'] if row['status']=='checked']
assert state['nextExecutionTask']==status['nextTask']
print(json.dumps(dict(planRounds=len(ids),paperIds=len(papers),detailedContracts=len(ids),
    orderedStepsAndNextMatch=True,focusedHours=list(map(float,totals)),localLinksValid=True,
    registeredWorkUnits=status['registeredWorkUnits'],remainingWorkUnits=status['remainingWorkUnits'],
    nextTask=status['nextTask'])))
