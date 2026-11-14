"""Replace the stopped grouped experiment with independent literal inputs."""
from hashlib import sha256
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
WORK = ROOT / 'outputs/research/mathematics'
archive = WORK / 'compression-header-group-attempt'
archive.mkdir(exist_ok=True)
frozen = json.loads((WORK / 'compression-header-case-frozen.json').read_text(encoding='utf8'))
for name, expected in frozen.items():
    if not name.startswith('CompressionHeaderCase'):
        continue
    source = ROOT / 'lean' / (name + '.lean')
    if source.exists():
        assert source.resolve().is_relative_to((ROOT / 'lean').resolve())
        assert sha256(source.read_bytes()).hexdigest() == expected
        source.replace(archive / source.name)
modules = []
for value in range(15, 67):
    module = 'CompressionHeaderLiteral' + str(value)
    modules.append(module)
    expected = 224 if value % 10 == 1 else 228
    text = ('import CompressionSuffixLayout\n\nset_option autoImplicit false\nset_option Elab.async false\n'
            'set_option maxRecDepth 8192\nset_option maxHeartbeats 0\n\nnamespace Cryptopals.' + module + '\n\n'
            'theorem exact_header : (LZSS.compress (CompressionSuffixLayout.headerFor ' + str(value) + ')).length = '
            + str(expected) + ' := by decide +kernel\n\nend Cryptopals.' + module + '\n')
    (ROOT / 'lean' / (module + '.lean')).write_text(text, encoding='utf8')
(WORK / 'compression-literal-header-plan.json').write_text(json.dumps(dict(
    modules=modules, inputs=52, rangeInclusive=[15, 66], windowsJobMemoryCapMiB=2048,
    groupedAttemptRetired=True), indent=2) + '\n', encoding='utf8')
print(json.dumps(dict(prepared=True, inputs=52, groupedSourcesArchived=True)))
