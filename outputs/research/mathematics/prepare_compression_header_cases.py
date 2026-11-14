"""Emit a small actual-compressor kernel certificate for all CBC header cases."""
from pathlib import Path
import json

ROOT = Path(__file__).resolve().parents[3]
WORK = ROOT / 'outputs/research/mathematics'
modules = []
for index, start in enumerate(range(15, 67, 8)):
    count = min(8, 67 - start)
    module = 'CompressionHeaderCase' + str(index).zfill(2)
    modules.append(module)
    text = ('import CompressionSuffixLayout\n\nset_option autoImplicit false\nset_option Elab.async false\n'
            'set_option maxRecDepth 8192\nset_option maxHeartbeats 0\n\n'
            'namespace Cryptopals.' + module + '\n\n'
            'theorem exact_headers : (List.range ' + str(count) + ').all (fun offset => decide\n'
            '  ((LZSS.compress (CompressionSuffixLayout.headerFor (' + str(start) + ' + offset))).length =\n'
            '    if (' + str(start) + ' + offset) % 10 = 1 then 224 else 228)) = true := by\n'
            '  decide +kernel\n\nend Cryptopals.' + module + '\n')
    (ROOT / 'lean' / (module + '.lean')).write_text(text, encoding='utf8')
(WORK / 'compression-header-case-plan.json').write_text(json.dumps(dict(
    modules=modules, start=15, endInclusive=66, inputs=52,
    actualManualCompressorEvaluated=True, cachedProfileOriginAssumed=False), indent=2) + '\n', encoding='utf8')
print(json.dumps(dict(prepared=True, modules=len(modules), actualHeaderInputs=52)))
