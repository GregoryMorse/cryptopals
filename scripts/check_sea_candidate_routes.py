"""Isolated SEA candidate-set, raw restriction and bounded matching checks."""

from __future__ import annotations

from datetime import UTC, datetime
from hashlib import sha256
import json
from math import isqrt
from pathlib import Path
import subprocess
import sys
import xml.etree.ElementTree as ET

from _common import ROOT, entrypoint, tool_environment


CSHARP = r"""using System.Numerics;
using System.Text.Json;
using Cryptopals.Set8;

var input = JsonSerializer.Deserialize<Input>(File.ReadAllText(args[0]),
    new JsonSerializerOptions { PropertyNameCaseInsensitive = true })!;
int setChecks = 0, restrictionChecks = 0;
foreach (bool manual in new[] { false, true }) {
    var candidates = new SeaCandidateSet(manual);
    var expected = new List<BigInteger>();
    foreach (string raw in input.Integers) {
        BigInteger value = BigInteger.Parse(raw);
        candidates.Add(value);
        if (!expected.Contains(value)) expected.Add(value);
        if (candidates.Count != expected.Count || !candidates.Values.Order().SequenceEqual(expected.Order()))
            throw new ArithmeticException("Candidate insertion changed the finite set.");
        if (manual && !candidates.Values.SequenceEqual(expected))
            throw new ArithmeticException("Manual insertion changed stable order.");
        ++setChecks;
    }
    candidates.RemoveWhere(value => value % 3 != 0);
    expected.RemoveAll(value => value % 3 != 0);
    if (!candidates.Values.Order().SequenceEqual(expected.Order())) throw new ArithmeticException("Candidate filter mismatch.");
    ++setChecks;
    foreach (int count in new[] { 0, 1, 2 }) {
        var singleton = new SeaCandidateSet(manual);
        for (int index = 0; index < count; ++index) singleton.Add(index - 7);
        bool rejected = false;
        try { if (singleton.Single() != -7) throw new ArithmeticException("Wrong singleton."); }
        catch (InvalidOperationException) { rejected = true; }
        if (rejected != (count != 1)) throw new ArithmeticException("Singleton guard mismatch.");
        ++setChecks;
    }
    foreach (var check in input.Restrictions) {
        var observations = check.Rows.Select(row => new SeaPrimeObservation(row.Ell, "test", row.Candidates)).ToArray();
        if (SeaCandidateChecks.Accept(BigInteger.Parse(check.Value), observations, manual) != check.Expected)
            throw new ArithmeticException("Raw restriction assertion mismatch.");
        ++restrictionChecks;
    }
}
var matching = new List<object>();
foreach (var fixture in input.Matching)
foreach (bool manualOrdering in new[] { false, true })
foreach (bool manualTables in new[] { false, true }) {
    var curve = new WeierstrassCurve(fixture.P, fixture.A, fixture.B);
    var rows = fixture.Rows.Select(row => new SeaPrimeObservation(row.Ell, "test", row.Candidates)).ToList();
    var (matches, work) = SeaPointCount.TwoListMatches(curve, new EcPoint(fixture.X, fixture.Y), fixture.Trace,
        fixture.Modulus, rows, fixture.Bound, fixture.Budget, manualOrdering, manualTables);
    matching.Add(new { fixture.Id, manualOrdering, manualTables, work,
        values = matches?.Values.Order().Select(value => value.ToString()).ToArray() });
}
Console.WriteLine(JsonSerializer.Serialize(new { setChecks, restrictionChecks, matching }));
record Row(int Ell, int[] Candidates);
record Check(string Value, Row[] Rows, bool Expected);
record Match(int Id, int P, int A, int B, int X, int Y, int Trace, int Modulus, int Bound, int Budget, Row[] Rows);
record Input(string[] Integers, Check[] Restrictions, Match[] Matching);
"""


def main() -> None:
    sys.path.insert(0, str(ROOT))
    from Python.Set8.elliptic_curve import WeierstrassCurve
    from Python.Set8.sea import PrimeObservation, _two_list_matches
    from Python.Set8.sea_candidates import CandidateSet, accept_restrictions

    integers = [0, -7, 3, 0, 7, -7, 9, -(1 << 192), 1 << 256, 3 * (1 << 200), 9]
    restrictions = []
    for value in [*range(-12, 13), -(1 << 256) + 1, (1 << 300) - 1]:
        for rows in [[], [(1, [0])], [(3, [])], [(3, [0, 1])], [(3, [-2])],
                     [(3, [1, 1]), (5, [0, 2])], [(2147483647, [0, 1])]]:
            restrictions.append(dict(value=str(value), rows=[dict(ell=p, candidates=cs) for p, cs in rows],
                                     expected=all(value % p in cs for p, cs in rows)))
    set_checks = restriction_checks = 0
    for manual in [False, True]:
        candidates, expected = CandidateSet(manual=manual), []
        for value in integers:
            candidates.add(value)
            if value not in expected:
                expected.append(value)
            assert len(candidates) == len(expected) and set(candidates) == set(expected)
            assert not manual or list(candidates) == expected
            assert all((query in candidates) == (query in expected) for query in [*integers, -999])
            set_checks += 1
        candidates.retain(lambda value: value % 3 == 0)
        assert set(candidates) == {value for value in expected if value % 3 == 0}
        set_checks += 1
        for count in [0, 1, 2]:
            singleton = CandidateSet(manual=manual)
            for index in range(count):
                singleton.add(index - 7)
            try:
                assert singleton.single() == -7 and count == 1
            except ValueError:
                assert count != 1
            set_checks += 1
        for check in restrictions:
            rows = [PrimeObservation(row['ell'], 'test', tuple(row['candidates'])) for row in check['rows']]
            assert accept_restrictions(int(check['value']), rows, manual=manual) == check['expected']
            restriction_checks += 1

    fixtures, expected_matching = [], {}
    for p, a, b in [(5, 1, 1), (7, 2, 3), (13, 2, 3), (17, 2, 3), (29, 2, 3)]:
        curve = WeierstrassCurve(p, a, b)
        points = [(x, y) for x in range(p) for y in range(p) if curve.contains((x, y))]
        for point in points[:2]:
            for trace in [0, 1]:
                primes = [ell for ell in [3, 5, 7] if ell != p][:2]
                rows = [PrimeObservation(ell, 'test', (0, 1, 1)) for ell in primes]
                bound, modulus = 2 * isqrt(p) + 2, 2
                assert modulus * primes[0] * primes[1] > 2 * bound
                complete, spent = _two_list_matches(curve, point, trace, modulus, rows, bound, 1024)
                expected = {candidate for candidate in range(-bound, bound + 1)
                            if candidate % modulus == trace % modulus
                            and all(candidate % row.ell in row.candidates for row in rows)
                            and curve.scale(point, p + 1 - candidate) is None}
                assert complete is not None and set(complete) == expected
                for budget in range(spent + 2):
                    identity = len(fixtures)
                    fixtures.append(dict(id=identity, p=p, a=a, b=b, x=point[0], y=point[1], trace=trace,
                                         modulus=modulus, bound=bound, budget=budget,
                                         rows=[dict(ell=row.ell, candidates=row.candidates) for row in rows]))
                    result, work = _two_list_matches(curve, point, trace, modulus, rows, bound, budget)
                    assert 0 <= work <= budget
                    assert result is None or (set(result) == expected and work == spent)
                    assert result is not None or work in [0, budget]
                    expected_matching[identity] = (None if result is None else sorted(result), work)

    folder = ROOT / 'outputs/research/sea-candidate-routes'
    folder.mkdir(parents=True, exist_ok=True)
    fixtures_path = folder / 'fixtures.json'
    fixtures_path.write_text(json.dumps(dict(integers=list(map(str, integers)), restrictions=restrictions, matching=fixtures)), encoding='utf8')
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
    assert native['setChecks'] == set_checks and native['restrictionChecks'] == restriction_checks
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
    assert aborts and completions
    for module in tuple(sys.modules.values()):
        filename = getattr(module, '__file__', None)
        if filename is not None:
            path = Path(filename).resolve()
            if path.is_relative_to(ROOT / 'Python') and path.suffix == '.py':
                assert 'Solution' not in path.name
                pins[path.relative_to(ROOT).as_posix()] = sha256(path.read_bytes()).hexdigest()
    assert all(sha256((ROOT / path).read_bytes()).hexdigest() == expected for path, expected in pins.items())
    receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True,
                   scope='Candidate helpers and finite bounded matching fixtures, not a complete controller or formal R6 exit.',
                   sourceSha256=pins, scriptSha256=sha256(Path(__file__).read_bytes()).hexdigest(),
                   setChecksPerHostAcrossRoutes=set_checks, rawRestrictionChecksPerHostAcrossRoutes=restriction_checks,
                   csharpMatchingCases=len(native['matching']), pythonMatchingCases=2 * len(native['matching']),
                   csharpBudgetDeferrals=aborts, csharpCompleteResults=completions,
                   independentBoundedTraceEnumeration=True, duplicateCandidateFixtures=True)
    (ROOT / 'docs/benchmarks/sea-candidate-routes.json').write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
    print(json.dumps({key: value for key, value in receipt.items() if key not in ['sourceSha256', 'scriptSha256', 'recordedAtUtc', 'scope']}))


if __name__ == '__main__':
    entrypoint(main)
