"""Complete signed matching sets and every budget edge on small curves."""

from __future__ import annotations

from datetime import UTC, datetime
from hashlib import sha256
import json
from math import isqrt, prod
from pathlib import Path
import subprocess
import sys
import xml.etree.ElementTree as ET

from _common import ROOT, entrypoint, tool_environment
from check_sea_candidate_routes import CSHARP


def main() -> None:
    sys.path.insert(0, str(ROOT))
    from Python.Set8.elliptic_curve import WeierstrassCurve
    from Python.Set8.sea import PrimeObservation, _two_list_matches

    fixtures, expected_matching = [], {}
    families = dict(empty=0, singleton=0, repeated=0, full_residues=0, empty_candidates=0)
    signs = set()
    for p, a, b in [(5, 1, 1), (7, 2, 3), (13, 2, 3), (17, 2, 3), (29, 2, 3)]:
        curve = WeierstrassCurve(p, a, b)
        points = [(x, y) for x in range(p) for y in range(p) if curve.contains((x, y))]
        selected_points = points[:2]
        for point in points:
            if point[1] == 0 and point not in selected_points:
                selected_points.append(point)
                break
        primes = [ell for ell in [3, 5, 7] if ell != p][:2]
        configurations = [
            ('empty', []),
            ('singleton', [(primes[0], (0, 1))]),
            ('repeated', [(ell, (0, 1, 1)) for ell in primes]),
            ('full_residues', [(primes[0], tuple(range(primes[0])))]),
            ('full_residues', [(ell, tuple(range(ell))) for ell in primes]),
            ('empty_candidates', [(primes[0], ())]),
        ]
        for point in selected_points:
            for trace in [0, 1]:
                for family, configuration in configurations:
                    rows = [PrimeObservation(ell, 'test', candidates) for ell, candidates in configuration]
                    bound, modulus = 2 * isqrt(p) + 2, 2
                    while modulus * prod(ell for ell, _ in configuration) <= 2 * bound:
                        modulus *= 2
                    assert trace < modulus and all(modulus % row.ell != 0 for row in rows)
                    complete, spent = _two_list_matches(curve, point, trace, modulus, rows, bound, 4096)
                    expected = {candidate for candidate in range(-bound, bound + 1)
                                if candidate % modulus == trace % modulus
                                and all(candidate % row.ell in row.candidates for row in rows)
                                and curve.scale(point, p + 1 - candidate) is None}
                    assert complete is not None and set(complete) == expected
                    signs.update((candidate > 0) - (candidate < 0) for candidate in expected)
                    for budget in range(spent + 2):
                        identity = len(fixtures)
                        fixtures.append(dict(id=identity, p=p, a=a, b=b, x=point[0], y=point[1], trace=trace,
                                             modulus=modulus, bound=bound, budget=budget,
                                             rows=[dict(ell=row.ell, candidates=row.candidates) for row in rows]))
                        result, work = _two_list_matches(curve, point, trace, modulus, rows, bound, budget)
                        assert 0 <= work <= budget and (result is not None or work in [0, budget])
                        assert result is None or (set(result) == expected and work == spent)
                        expected_matching[identity] = (None if result is None else sorted(result), work)
                        families[family] += 1
    assert {-1, 0, 1} <= signs

    folder = ROOT / 'outputs/research/sea-matching-routes'
    folder.mkdir(parents=True, exist_ok=True)
    fixtures_path = folder / 'fixtures.json'
    fixtures_path.write_text(json.dumps(dict(integers=[], restrictions=[], matching=fixtures)), encoding='utf8')
    sources = [ROOT / path for path in ['CSharp/Shared/Entropy.cs', 'CSharp/Shared/Reliability.cs', 'CSharp/Set5/Arithmetic.cs',
        'CSharp/Set8/NumberTheory.cs', 'CSharp/Set8/EllipticCurve.cs', 'CSharp/Set8/OrderCertificate.cs',
        'CSharp/Set8/PrimeField.cs', 'CSharp/Set8/SchoofPrimes.cs', 'CSharp/Set8/Schoof.cs', 'CSharp/Set8/EtaModular.cs']]
    sources += sorted((ROOT / 'CSharp/Set8').glob('Sea*.cs'))
    assert all('Solution' not in path.name for path in sources)
    pins = {path.relative_to(ROOT).as_posix(): sha256(path.read_bytes()).hexdigest() for path in sources}
    project = ET.Element('Project', Sdk='Microsoft.NET.Sdk')
    properties = ET.SubElement(project, 'PropertyGroup')
    for key, value in dict(OutputType='Exe', TargetFramework='net10.0', ImplicitUsings='enable', Nullable='enable',
                           TreatWarningsAsErrors='true', EnableDefaultCompileItems='false', UseSharedCompilation='false',
                           BuildInParallel='false').items():
        ET.SubElement(properties, key).text = value
    items = ET.SubElement(project, 'ItemGroup')
    ET.SubElement(items, 'Compile', Include='Program.cs')
    for path in sources:
        ET.SubElement(items, 'Compile', Include=str(path))
    project_path = folder / 'Mathematics.csproj'
    ET.ElementTree(project).write(project_path, encoding='utf-8')
    (folder / 'Program.cs').write_text(CSHARP, encoding='utf8')
    environment = tool_environment()
    environment.update(DOTNET_SKIP_FIRST_TIME_EXPERIENCE='1', DOTNET_GENERATE_ASPNET_CERTIFICATE='false',
                       DOTNET_NOLOGO='1', APPDATA=str(folder / 'appdata'))
    Path(environment['APPDATA']).mkdir(exist_ok=True)
    commands = [['dotnet', 'restore', str(project_path), '--configfile', str(ROOT / 'CSharp/NuGet.Config')],
                ['dotnet', 'build', '--no-restore', str(project_path), '-m:1'],
                ['dotnet', str(folder / 'bin/Debug/net10.0/Mathematics.dll'), str(fixtures_path)]]
    for index, command in enumerate(commands):
        result = subprocess.run(command, cwd=ROOT, env=environment, capture_output=True, text=True, encoding='utf8', timeout=900)
        (folder / f'stage-{index}.log').write_text(result.stdout + result.stderr, encoding='utf8')
        if result.returncode:
            raise RuntimeError((result.stdout + result.stderr)[-6000:])
    native = json.loads(result.stdout)
    aborts = completions = 0
    for row in native['matching']:
        fixture = fixtures[row['Id']]
        observations = [PrimeObservation(item['ell'], 'test', tuple(item['candidates'])) for item in fixture['rows']]
        expected, spent = expected_matching[row['Id']]
        assert row['work'] == spent and (None if row['values'] is None else list(map(int, row['values']))) == expected
        for manual_group in [False, True]:
            curve = WeierstrassCurve(fixture['p'], fixture['a'], fixture['b'], manual=manual_group)
            actual, work = _two_list_matches(curve, (fixture['x'], fixture['y']), fixture['trace'], fixture['modulus'],
                                             observations, fixture['bound'], fixture['budget'],
                                             manual_ordering=row['manualOrdering'], manual_tables=row['manualTables'])
            assert work == spent and (None if actual is None else sorted(actual)) == expected
        aborts += expected is None
        completions += expected is not None
    assert len(native['matching']) == 4 * len(fixtures) and aborts and completions
    for module in tuple(sys.modules.values()):
        filename = getattr(module, '__file__', None)
        if filename is not None:
            path = Path(filename).resolve()
            if path.is_relative_to(ROOT / 'Python') and path.suffix == '.py':
                assert 'Solution' not in path.name
                pins[path.relative_to(ROOT).as_posix()] = sha256(path.read_bytes()).hexdigest()
    assert all(sha256((ROOT / path).read_bytes()).hexdigest() == expected for path, expected in pins.items())
    receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True,
                   scope='Isolated signed matching across all budget boundaries, both ordering/table routes and both Python group routes; no full controller or delegated code.',
                   sourceSha256=pins, scriptSha256=sha256(Path(__file__).read_bytes()).hexdigest(),
                   harnessSha256={'scripts/check_sea_candidate_routes.py': sha256((ROOT / 'scripts/check_sea_candidate_routes.py').read_bytes()).hexdigest()},
                   csharpMatchingCases=len(native['matching']), pythonMatchingCases=2 * len(native['matching']),
                   csharpBudgetDeferrals=aborts, csharpCompleteResults=completions, fixtureFamilies=families,
                   independentBoundedTraceEnumeration=True, candidateSigns=sorted(signs), emptyAndModulusOneGroups=True,
                   emptyCandidateArraysAreAdditionalNativeChecks=True)
    (ROOT / 'docs/benchmarks/sea-matching-routes.json').write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
    print(json.dumps({key: value for key, value in receipt.items() if key not in ['sourceSha256', 'scriptSha256', 'harnessSha256', 'recordedAtUtc', 'scope']}))


if __name__ == '__main__':
    entrypoint(main)
