"""Check an immutable receipt's pinned source/audit evidence, not later archive additions.

This is evidence verification, not a fresh Lean kernel build. In particular it
does not regenerate a historical receipt from a shared, growing failure folder.
"""
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

from check_proof_coverage import ALLOWED_AXIOMS, DEPENDENCIES, PRINT, without_comments

ROOT = Path(__file__).resolve().parents[1]


def read(path):
    return json.loads((ROOT / path).read_text(encoding='utf8'))


def verify_pins(pins):
    for relative, expected in pins.items():
        path = (ROOT / relative).resolve()
        assert path.is_relative_to(ROOT) and path.is_file(), relative
        assert re.fullmatch(r'[0-9a-f]{64}', expected), relative
        assert sha256(path.read_bytes()).hexdigest() == expected, relative


def check(relative):
    path = (ROOT / relative).resolve()
    assert path.is_relative_to(ROOT / 'docs/benchmarks') and path.suffix == '.json'
    receipt = read(relative)
    assert receipt['passed'] and receipt['pureMathematicsOnly']
    assert receipt['toolchain'] == 'leanprover/lean4:v4.35.0-rc3'
    protected = read('outputs/research/mathematics/controller-wip.json')['protectedSourceSha256']
    verify_pins(protected)
    assert receipt['reservedSourceSha256'] == protected
    assert not set(receipt['sourceSha256']).intersection(protected)
    pin_fields = ['sourceSha256', 'sourceCheckEvidenceSha256', 'developmentEvidenceSha256',
                  'retainedEvidenceSha256', 'reusedExactSourceReceiptSha256']
    for field in pin_fields:
        verify_pins(receipt[field])
    for source in receipt['sourceSha256']:
        code = without_comments((ROOT / source).read_text(encoding='utf8'))
        assert not re.search(r'\b(?:sorry|admit|axiom|native_decide)\b', code), source
    names = receipt['theoremNames']
    assert len(names) == len(set(names)) == receipt['checkedExactNames']
    queried = {}
    for module, record in receipt['sourceChecks'].items():
        assert record['exitCode'] == 0 and record['sourceStableDuringCompilation']
        source = 'lean/' + module.replace('.', '/') + '.lean'
        assert record['sourceSha256'] == receipt['sourceSha256'][source]
        verify_pins(record['projectDependencySha256'])
        assert all(receipt['sourceSha256'][p] == h for p, h in record['projectDependencySha256'].items())
        assert module.startswith('Audit') or record['diagnosticLines'] == 0
        memory = receipt['windowsMemoryChecks'][module]
        assert memory['exitCode'] == 0 and memory['internalMemoryCapMiB'] == record['memoryCapMiB']
        assert memory['peakJobMemoryMiB'] <= memory['windowsJobMemoryCapMiB'] + 4
        if not module.startswith('Audit'):
            continue
        expected_names = PRINT.findall((ROOT / source).read_text(encoding='utf8'))
        logs = [p for p in receipt['sourceCheckEvidenceSha256'] if p.endswith('/' + module + '.log')]
        assert len(logs) == 1
        log = (ROOT / logs[0]).read_text(encoding='utf8')
        reports = DEPENDENCIES.findall(log)
        assert [name for name, _ in reports] == expected_names
        assert not DEPENDENCIES.sub('', log).strip()
        for name, raw in reports:
            axioms = sorted({part.strip() for part in raw.split(',') if part.strip()})
            assert set(axioms) <= ALLOWED_AXIOMS
            assert name not in queried or queried[name] == axioms
            queried[name] = axioms
    assert set(queried) == set(names)
    assert {name: queried[name] for name in names} == receipt['axiomDependencies']
    return dict(passed=True, receipt=relative, exactNames=len(names),
                pinnedDevelopmentFiles=len(receipt['developmentEvidenceSha256']),
                allPinnedEvidencePresentAndUnchanged=True, freshKernelBuild=False,
                unlistedLaterArchiveEntriesAreOutsideThisHistoricalReceipt=True)


if __name__ == '__main__':
    assert len(sys.argv) > 1
    for argument in sys.argv[1:]:
        print(json.dumps(check(argument)))
