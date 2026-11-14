"""Assemble the closed R9 producer graph from its five exact-source receipts."""
from hashlib import sha256
import json
import re
from pathlib import Path

root = Path.cwd()
paths = [
    ('R9.1', 'docs/benchmarks/curve-auxiliary-substitution-source-checkpoint.json'),
    ('R9.2a', 'docs/benchmarks/curve-generator-input-bounds-source-checkpoint.json'),
    ('R9.2b', 'docs/benchmarks/curve-residue-input-bounds-source-checkpoint.json'),
    ('R9.3', 'docs/benchmarks/curve-state-input-bounds-source-checkpoint.json'),
    ('R9.4', 'docs/benchmarks/curve-counter-finite-budgets-source-checkpoint.json'),
]

def read(path):
    return json.loads((root / path).read_text(encoding='utf8'))

def digest(path):
    return sha256((root / path).read_bytes()).hexdigest()

prior = read(paths[-1][1])
assert prior['passed'] and prior['completeR94']
base = read(prior['parameterProducerMap'])
assert base['status'] == 'checked: full R9.4 source/name/axiom gate passed'
rows = []
for round_id, path in paths:
    receipt = read(path)
    assert receipt['passed']
    for source, expected in receipt['sourceSha256'].items():
        assert digest(source) == expected, source
    rows.append(dict(round=round_id, receipt=path, receiptSha256=digest(path),
        endpoints=receipt['theorems'], modules=len(receipt['modules']),
        completeDomain=receipt['scope'], producerMap=receipt.get('parameterProducerMap')))

stages = [
    dict(parameter='actual auxiliary selection', producer='Cryptopals.CurveAuxiliarySharpGenerated.sea_bound',
        formula='N=p.size+6, B=16384+16*p.size, M=65536+16*p.size; the actual classical and SEA prefixes have proved counts/levels',
        consumers=['Cryptopals.CurveGlobalLeafInputPrices.sea_sum_bound','Cryptopals.CurveGlobalLeafInputPrices.classical_sum_bound']),
    dict(parameter='generator layout/degree/precision/raw height', producer='Cryptopals.CurveGeneratorOriginalBounds.complete_cost',
        formula='Original p, actual selected level bounded by B, original verification/route/host settings. Eta scale s<=12 retains true 12/s layouts.',
        consumers=['Cryptopals.CurveObservationInputPrices.selected_step_bound']),
    dict(parameter='full fast parents and all discarded prefixes', producer='Cryptopals.CurveAtkinParentInputPrices.selected_fast_bound',
        formula='Complete root/kernel/regular/quotient/Frobenius/retry/sign/Atkin-degree/candidate prices at original p,a,b,B,verification',
        consumers=['Cryptopals.CurveObservationInputPrices.selected_step_bound']),
    dict(parameter='fresh classical residues and independent certification', producer='Cryptopals.CurveClassicalRetryInputPrices.original_fresh_bound',
        formula='H=max(p.size,max(abs(a).size,abs(b).size))+4, width<=B^2+1, both signs, once-only first checks and paid later parents',
        consumers=['Cryptopals.CurveObservationInputPrices.selected_step_bound','Cryptopals.CurveGlobalLeafInputPrices.sea_sum_bound','Cryptopals.CurveGlobalLeafInputPrices.classical_sum_bound']),
    dict(parameter='global state/cache/pending/CRT/table/scalar lifetimes', producer='Cryptopals.CurveGlobalStateInputBounds.completed_state_bounds',
        formula='Original N,B bit/cell bounds; actual precheck precedes returned-list length<=public matching limit. Independent M-based full fees stay original-input functions.',
        consumers=['Cryptopals.CurveGlobalControllerInputPrices.complete_controller_cost','Cryptopals.CurveGlobalControllerInputPrices.complete_classical_cost']),
    dict(parameter='whole original admission/selector/core composition', producer='Cryptopals.CurveOriginalFinitePrices.sea_bound',
        formula='Once-only original entry plus original selector plus complete controller/core price, including rejection and sampler abort. No tables, results or reached arrays are price arguments.',
        consumers=['Cryptopals.CurveOriginalFinitePrices.sea_complete_cost','Cryptopals.CurveOriginalFinitePrices.classical_complete_cost']),
    dict(parameter='general signed and canonical original-entry specializations', producer='Cryptopals.CurveCanonicalSeaPrices.original_bound',
        formula='General signed H retained; canonical a,b give H=n+4 and proved p-valued static size-shape fee. Shape values never replace the executed curve.',
        consumers=['Cryptopals.CurveOriginalSignedInputs.order_with_price','Cryptopals.CurveOriginalFinitePrices.sea_order_with_price','Cryptopals.CurveOriginalSignedInputs.canonical_order_with_price','Cryptopals.CurveCanonicalSeaPrices.order_with_price']),
]
result = dict(round='R9.5', stageContracts=stages, completedSubstitutions=rows,
    obligationFamilies=base['obligationFamilies'], publicConsumers=base['publicConsumers'],
    originalEntryEndpointNames=[item['theorem'] for item in base['publicConsumers']],
    originalPriceArguments=base['originalPriceArguments'], publicPremises=base['publicPremises'],
    interpretation='The A6e.1 arithmetic parameter graph is complete on the explicitly stated mathematical and representability domains. No physical allocator/runtime/ABI, cryptographic law or whole parent challenge is certified by this graph.',
    unconsumedMathematicalParameterLeaves=[], completeA6e1=True, completeA6e2=False,
    remaining=['R10 supported implemented asymptotics, all 43 required paper scopes, probability event composition and errata.','R11 fresh combined mathematical source build/publication and exact delegated handoff.'],
    status='pending: full R9 exact-name audit')
items = [('lean/CurveOriginalFinitePrices.lean','classicalPrice'),
    ('lean/CurveOriginalFinitePrices.lean','seaPrice'),
    ('lean/CurveOriginalSignedInputs.lean','price'),
    ('lean/CurveCanonicalSeaPrices.lean','price')]
price_definitions = []
for file, name in items:
    source = (root / file).read_text(encoding='utf8')
    found = re.search(r'^(?:noncomputable )?def ' + name + r'\b.*?(?=^theorem |^omit |^variable |^attribute |^end |^def |^noncomputable def |\Z)', source, re.M | re.S)
    assert found and not re.search(r'\b(?:tables|selected|accepted|report|result|fieldPredicateWork)\b', found.group())
    price_definitions.append(dict(source=file, definition=name, header=found.group().split(':=',1)[0].strip(),
        observedRunArgumentAbsent=True, bodyUsesOnlyStaticPrices=True))
result['publicPriceDefinitions'] = price_definitions
(root / 'outputs/research/mathematics/r95-parameter-graph.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf8')
print(json.dumps(dict(prepared=True, stages=len(stages), sourceRounds=len(rows), endpoints=sum(item['endpoints'] for item in rows))))
