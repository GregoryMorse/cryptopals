"""Emit bounded kernel-check chunks for every measured profile, not its origin."""
from hashlib import sha256
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
WORK = ROOT / 'outputs/research/mathematics'
source = WORK / 'compression-static-lengths.json'
data = json.loads(source.read_text(encoding='utf8'))
assert data['passed'] and not data['kernelCertificate']
stream, cbc = data['channels']['stream']['stages'], data['channels']['cbc']['stages']
assert len(stream) == len(cbc) == 44
rows = []
for stage, other in zip(stream, cbc, strict=True):
    assert stage['beam'] == other['beam'] == [data['secret'][:stage['depth'] - 1]]
    expected = [stage['beam'][0] + letter for letter in data['alphabet']]
    assert [row['word'] for row in stage['candidates']] == expected
    assert stage['candidates'] == other['candidates']
    assert stage['minimumCount'] == other['minimumCount'] == 1
    assert stage['earlierMinimumRank'] == other['earlierMinimumRank'] == 0
    position = data['alphabet'].index(data['secret'][stage['depth'] - 1])
    assert stage['targetPosition'] == other['targetPosition'] == position
    rows.append((position, [row['rawLengths'] for row in stage['candidates']]))
modules = []
for offset in range(0, len(rows), 4):
    module = 'CompressionFixtureChunk' + str(offset // 4).zfill(2)
    modules.append(module)
    text = ('import CompressionFixtureChecks\n\nset_option autoImplicit false\n'
            'set_option Elab.async false\nset_option maxRecDepth 8192\n'
            'set_option maxHeartbeats 0\n\nnamespace Cryptopals.' + module + '\n\n')
    entries = []
    for position, profiles in rows[offset:offset + 4]:
        entries.append('(' + str(position) + ', ' + json.dumps(profiles, separators=(',', ':')) + ')')
    text += 'def rows : List (Nat × CompressionFixtureChecks.Row) := [\n' + ',\n'.join(entries) + ']\n\n'
    text += ('theorem exact_profiles_pass : CompressionFixtureChecks.checkRows rows = true := by\n'
             '  decide +kernel\n\nend Cryptopals.' + module + '\n')
    (ROOT / 'lean' / (module + '.lean')).write_text(text, encoding='utf8')
(WORK / 'compression-fixture-proof-plan.json').write_text(json.dumps(dict(
    dataSha256=sha256(source.read_bytes()).hexdigest(), rows=len(rows), profiles=2860,
    rawLengthValues=185900, modules=modules, exactProfileOriginProved=False,
    meaning='Kernel-check every measured profile shape and strict total-score separation in both channels; source-compressor origin remains separate.'), indent=2) + '\n', encoding='utf8')
print(json.dumps(dict(prepared=True, modules=len(modules), rows=len(rows), rawLengthValues=185900,
                     exactProfileOriginProved=False)))
