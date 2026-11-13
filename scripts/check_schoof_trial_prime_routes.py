"""Isolated native manual-prime checks against independent segmented sieves.

Only SchoofPrimes.cs and the leaf Python prime module are loaded. This is
corroborating source-route evidence, not a replacement for the Lean theorem.
"""

from __future__ import annotations

from datetime import UTC, datetime
from hashlib import sha256
import importlib.util
import json
from math import isqrt
from pathlib import Path
import subprocess
import xml.etree.ElementTree as ET

from _common import ROOT, entrypoint, tool_environment


def segmented(lower: int, upper: int) -> dict[int, bool]:
    """Mark multiples, independently of either candidate's divisor loop."""
    limit = isqrt(upper)
    base = bytearray(b'\1') * (limit + 1)
    base[:2] = b'\0\0'
    for prime in range(2, isqrt(limit) + 1):
        if base[prime]:
            base[prime * prime::prime] = b'\0' * ((limit - prime * prime) // prime + 1)
    flags = bytearray(b'\1') * (upper - lower + 1)
    for prime in range(2, limit + 1):
        if base[prime]:
            first = max(prime * prime, ((lower + prime - 1) // prime) * prime)
            if first <= upper:
                flags[first - lower::prime] = b'\0' * ((upper - first) // prime + 1)
    return {value: value >= 2 and bool(flags[value - lower]) for value in range(lower, upper + 1)}


CSHARP = '''using System.Text.Json;
using Cryptopals.Set8;
int[] values = JsonSerializer.Deserialize<int[]>(File.ReadAllText(args[0]))!;
Console.Write(JsonSerializer.Serialize(values.Select(SchoofPrimes.TrialPrime).ToArray()));
'''


def main() -> None:
    expected = segmented(0, 8192)
    expected.update(segmented(2**31 - 2048, 2**31 - 1))
    expected.update({value: False for value in [-2**31, -100, -2, -1]})
    expected.update({factor * factor: False for factor in [2, 3, 5, 7, 31, 127, 257, 997, 46337, 46340]})
    values = sorted(expected)
    native_path = ROOT / 'CSharp/Set8/SchoofPrimes.cs'
    python_path = ROOT / 'Python/Set8/schoof_primes.py'
    source_pins = {path.relative_to(ROOT).as_posix(): sha256(path.read_bytes()).hexdigest()
                   for path in [native_path, python_path]}
    spec = importlib.util.spec_from_file_location('_schoof_trial_math', python_path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    python_values = [module.trial_prime(value) for value in values]
    assert python_values == [expected[value] for value in values]

    folder = ROOT / 'outputs/research/schoof-trial-prime-routes'
    folder.mkdir(parents=True, exist_ok=True)
    fixture_path = folder / 'values.json'
    fixture_path.write_text(json.dumps(values), encoding='utf8')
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
    csharp_values = json.loads(result.stdout)
    assert csharp_values == python_values
    assert all(sha256((ROOT / path).read_bytes()).hexdigest() == pin for path, pin in source_pins.items())
    receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True,
        scope='Isolated actual manual trial-prime routes; independent full/segmented sieve fixtures, signed rejection, squares and Int32 upper-bound segment. Not a general proof or protocol run.',
        sourceSha256=source_pins, scriptSha256=sha256(Path(__file__).read_bytes()).hexdigest(),
        checkerDependenciesSha256={'scripts/_common.py': sha256((ROOT / 'scripts/_common.py').read_bytes()).hexdigest()},
        csharpCases=len(values), pythonCases=len(values), ordinaryRange=[0, 8192],
        int32UpperSegment=[2**31 - 2048, 2**31 - 1], fixturesSha256=sha256(fixture_path.read_bytes()).hexdigest(),
        resultSha256=sha256(json.dumps(python_values).encode()).hexdigest(),
        protectedDraftsImported=False, globalChallengeRunnerUsed=False)
    (ROOT / 'docs/benchmarks/schoof-trial-prime-routes.json').write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
    print(json.dumps(dict(passed=True, csharpCases=len(values), pythonCases=len(values))))


if __name__ == '__main__':
    entrypoint(main)
