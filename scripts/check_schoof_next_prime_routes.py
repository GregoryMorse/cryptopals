"""Isolated bounded next-prime/characteristic-skip checks against sieves."""

from __future__ import annotations

from bisect import bisect_right
from datetime import UTC, datetime
from hashlib import sha256
import importlib.util
from itertools import accumulate
import json
from operator import mul
from pathlib import Path
import subprocess
import xml.etree.ElementTree as ET

from _common import ROOT, entrypoint, tool_environment
from check_schoof_trial_prime_routes import segmented


CSHARP = '''using System.Numerics;
using System.Text.Json;
using Cryptopals.Set8;
using var fixture = JsonDocument.Parse(File.ReadAllText(args[0]));
var searches = new List<object>();
foreach (var row in fixture.RootElement.GetProperty("previous").EnumerateArray())
{
    int previous = row.GetInt32();
    try { searches.Add(new { previous, kind = "ok", value = (int?)SchoofPrimes.NextPrime(previous) }); }
    catch (ArgumentOutOfRangeException) { searches.Add(new { previous, kind = "invalid", value = (int?)null }); }
    catch (OverflowException) { searches.Add(new { previous, kind = "overflow", value = (int?)null }); }
}
var prefixes = new List<int[]>();
foreach (var row in fixture.RootElement.GetProperty("prefixes").EnumerateArray())
    prefixes.Add(SchoofPrimes.SelectOdd(BigInteger.Parse(row.GetProperty("field").GetString()!),
        BigInteger.Parse(row.GetProperty("bound").GetString()!)));
Console.Write(JsonSerializer.Serialize(new { searches, prefixes }));
'''


def main() -> None:
    previous_values = sorted(set([-2**31, -1, 0, *range(1, 2049), *range(2**30 - 64, 2**30),
                                  2**30, 2**30 + 1, 2**31 - 1]))
    small = segmented(0, 8192)
    high = segmented(2**30 - 64, 2**30 + 2048)
    high.update(segmented(2**31 - 1, 2**31 + 2048))
    primes = sorted(value for value, prime in (small | high).items() if prime)
    expected_python, expected_csharp = [], []
    for previous in previous_values:
        if previous < 1:
            expected_python.append(dict(previous=previous, kind='invalid', value=None))
            expected_csharp.append(expected_python[-1])
        else:
            prime = primes[bisect_right(primes, previous)]
            assert previous < prime <= 2 * previous
            expected_python.append(dict(previous=previous, kind='ok', value=prime))
            expected_csharp.append(dict(previous=previous, kind='overflow', value=None)
                                   if 2 * previous > 2**31 - 1 else expected_python[-1])

    prefix_inputs = [dict(field=str(field), bound=str(bound)) for field in [5, 7, 11, 13, 97]
                     for bound in [0, 1, 2, 8, 128, 2**32, 2**128]]
    expected_prefixes = []
    for row in prefix_inputs:
        field, bound = int(row['field']), int(row['bound'])
        candidates = [prime for prime, is_prime in small.items() if is_prime and prime > 2 and prime != field]
        products = [1, *accumulate(candidates, mul)]
        count = next(index for index, product in enumerate(products) if product > 2 * bound)
        expected_prefixes.append(candidates[:count])

    native_path = ROOT / 'CSharp/Set8/SchoofPrimes.cs'
    python_path = ROOT / 'Python/Set8/schoof_primes.py'
    source_pins = {path.relative_to(ROOT).as_posix(): sha256(path.read_bytes()).hexdigest()
                   for path in [native_path, python_path]}
    spec = importlib.util.spec_from_file_location('_schoof_next_math', python_path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    actual_python = []
    for previous in previous_values:
        try:
            actual_python.append(dict(previous=previous, kind='ok', value=module.next_prime(previous)))
        except ValueError:
            actual_python.append(dict(previous=previous, kind='invalid', value=None))
    assert actual_python == expected_python
    actual_prefixes = [list(module.select_odd_auxiliaries(int(row['field']), int(row['bound']))) for row in prefix_inputs]
    assert actual_prefixes == expected_prefixes

    folder = ROOT / 'outputs/research/schoof-next-prime-routes'
    folder.mkdir(parents=True, exist_ok=True)
    fixture_path = folder / 'values.json'
    fixture_path.write_text(json.dumps(dict(previous=previous_values, prefixes=prefix_inputs)), encoding='utf8')
    (folder / 'Program.cs').write_text(CSHARP, encoding='utf8')
    project = ET.Element('Project', Sdk='Microsoft.NET.Sdk')
    properties = ET.SubElement(project, 'PropertyGroup')
    for key, value in dict(OutputType='Exe', TargetFramework='net10.0', ImplicitUsings='enable', Nullable='enable',
                           TreatWarningsAsErrors='true', EnableDefaultCompileItems='false', UseSharedCompilation='false',
                           BuildInParallel='false').items():
        ET.SubElement(properties, key).text = value
    items = ET.SubElement(project, 'ItemGroup')
    ET.SubElement(items, 'Compile', Include='Program.cs')
    ET.SubElement(items, 'Compile', Include=str(native_path))
    project_path = folder / 'Mathematics.csproj'
    ET.ElementTree(project).write(project_path, encoding='utf-8')
    environment = tool_environment()
    environment.update(DOTNET_SKIP_FIRST_TIME_EXPERIENCE='1', DOTNET_GENERATE_ASPNET_CERTIFICATE='false',
                       DOTNET_NOLOGO='1', APPDATA=str(folder / 'appdata'))
    Path(environment['APPDATA']).mkdir(exist_ok=True)
    commands = [['dotnet', 'restore', str(project_path), '--configfile', str(ROOT / 'CSharp/NuGet.Config')],
                ['dotnet', 'build', '--no-restore', str(project_path), '-m:1'],
                ['dotnet', str(folder / 'bin/Debug/net10.0/Mathematics.dll'), str(fixture_path)]]
    for index, command in enumerate(commands):
        result = subprocess.run(command, cwd=ROOT, env=environment, capture_output=True, text=True, encoding='utf8', timeout=180)
        (folder / f'stage-{index}.log').write_text(result.stdout + result.stderr, encoding='utf8')
        if result.returncode:
            raise RuntimeError((result.stdout + result.stderr)[-6000:])
    native = json.loads(result.stdout)
    assert native['searches'] == expected_csharp and native['prefixes'] == expected_prefixes
    assert all(sha256((ROOT / path).read_bytes()).hexdigest() == pin for path, pin in source_pins.items())
    receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True,
        scope='Actual bounded next-prime routes against independent segmented sieve/ordered prime lists; characteristic skips exercised through isolated public odd selector. This is not a proof of the still-open complete selector milestone.',
        sourceSha256=source_pins, scriptSha256=sha256(Path(__file__).read_bytes()).hexdigest(),
        checkerDependenciesSha256={path: sha256((ROOT / path).read_bytes()).hexdigest()
            for path in ['scripts/_common.py', 'scripts/check_schoof_trial_prime_routes.py']},
        csharpNextCases=len(previous_values), pythonNextCases=len(previous_values), selectorSkipCasesPerHost=len(prefix_inputs),
        checkedOverflowCases=sum(row['kind'] == 'overflow' for row in expected_csharp),
        invalidPreviousCases=sum(row['kind'] == 'invalid' for row in expected_python),
        fixturesSha256=sha256(fixture_path.read_bytes()).hexdigest(),
        harnessSha256=sha256((folder / 'Program.cs').read_bytes()).hexdigest(),
        resultSha256=sha256(json.dumps(dict(python=actual_python, csharp=native['searches'], prefixes=actual_prefixes)).encode()).hexdigest(),
        protectedDraftsImported=False, globalChallengeRunnerUsed=False)
    (ROOT / 'docs/benchmarks/schoof-next-prime-routes.json').write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
    print(json.dumps(dict(passed=True, nextCasesPerHost=len(previous_values), selectorSkipCasesPerHost=len(prefix_inputs))))


if __name__ == '__main__':
    entrypoint(main)
