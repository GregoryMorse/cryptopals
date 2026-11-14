"""Isolated manual refinement ordering/cache and complete controller checks."""

from __future__ import annotations

import argparse
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import xml.etree.ElementTree as ET

from _common import ROOT, entrypoint, tool_environment


from check_sea_resolve_routes import CSHARP as CONTROLLER_CSHARP
from _sea_refinement_fixture import check_python, extend_csharp

CSHARP = extend_csharp(CONTROLLER_CSHARP)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--receipt', type=Path, default=Path('docs/benchmarks/sea-refinement-routes.json'))
    parser.add_argument('--work-dir', type=Path, default=Path('outputs/research/sea-refinement-routes'))
    options = parser.parse_args()
    target = (ROOT / options.receipt).resolve()
    folder = (ROOT / options.work_dir).resolve()
    if not target.is_relative_to(ROOT) or not folder.is_relative_to(ROOT):
        raise ValueError('Receipt and work directory must be within the repository')
    script_hash = sha256(Path(__file__).read_bytes()).hexdigest()
    dependencies = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in
        ['scripts/_common.py', 'scripts/check_sea_resolve_routes.py', 'scripts/_sea_refinement_fixture.py']}
    sys.path.insert(0, str(ROOT))
    from Python.Set8.sea import count_points_sea

    curves = [dict(p=p, a=str(a), b=str(b)) for p, a, b in
              [(5,1,1), (7,2,3), (13,2,3), (17,2,3), (29,2,3), (97,2,3), (101,2,3), (1009,7,11),
               (13,2+13*(1 << 90),3-13*(1 << 100))]]
    direct = {(row['p'], row['a'], row['b']): 1 + sum(
        (y*y-x*x*x-int(row['a'])*x-int(row['b'])) % row['p'] == 0
        for x in range(row['p']) for y in range(row['p'])) for row in curves}
    folder.mkdir(parents=True, exist_ok=True)
    fixture_path = folder / 'fixtures.json'
    fixture_path.write_text(json.dumps(curves), encoding='utf8')
    sources = [ROOT / path for path in ['CSharp/Shared/Entropy.cs', 'CSharp/Shared/Reliability.cs', 'CSharp/Set5/Arithmetic.cs',
        'CSharp/Set8/NumberTheory.cs', 'CSharp/Set8/EllipticCurve.cs', 'CSharp/Set8/OrderCertificate.cs',
        'CSharp/Set8/PrimeField.cs', 'CSharp/Set8/SchoofPrimes.cs', 'CSharp/Set8/Schoof.cs', 'CSharp/Set8/EtaModular.cs']]
    sources += sorted((ROOT / 'CSharp/Set8').glob('Sea*.cs'))
    assert all('Solution' not in path.name for path in sources)
    pins = {path.relative_to(ROOT).as_posix(): sha256(path.read_bytes()).hexdigest() for path in sources}
    for module in tuple(sys.modules.values()):
        filename = getattr(module, '__file__', None)
        if filename is not None:
            path = Path(filename).resolve()
            if path.is_relative_to(ROOT / 'Python') and path.suffix == '.py':
                assert 'Solution' not in path.name
                pins[path.relative_to(ROOT).as_posix()] = sha256(path.read_bytes()).hexdigest()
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
                ['dotnet', str(folder / 'bin/Debug/net10.0/Mathematics.dll'), str(fixture_path)]]
    for index, command in enumerate(commands):
        result = subprocess.run(command, cwd=ROOT, env=environment, capture_output=True, text=True, encoding='utf8', timeout=900)
        (folder / f'stage-{index}.log').write_text(result.stdout+result.stderr, encoding='utf8')
        if result.returncode:
            raise RuntimeError((result.stdout+result.stderr)[-6000:])
    decoded = json.loads(result.stdout)
    primitives = check_python()
    assert decoded['primitives'] == primitives
    native = decoded['controllers']
    assert len(native) == len(curves)*2**4*3
    assert max(row['refinements'] for row in native) >= 2
    for row in native:
        p, a, b = row['P'], int(row['A']), int(row['B'])
        assert int(row['order']) == direct[(p,row['A'],row['B'])]
        for manual_group in [False, True]:
            progress = []
            counted = count_points_sea(a,b,p, integer_relation=row['integerRelation'],
                matching_budget=row['budget'], verify_observations=row['verified'],
                manual_ordering=row['manualOrdering'], manual_tables=row['manualTables'], manual_group=manual_group,
                progress=lambda item: progress.append(dict(ell=item.ell, method=item.method, candidates=list(item.candidates))))
            assert counted.order == int(row['order']) and counted.trace == int(row['trace'])
            assert counted.modulus == int(row['modulus']) and counted.matching_work == row['work']
            assert counted.schoof_refinements == row['refinements'] and counted.schoof_cross_checks == row['crossChecks']
            assert counted.point_attempts == row['pointAttempts'] and progress == row['progress']
            if row['verified'] or row['budget'] == 0:
                assert counted.point_attempts == 0
    for module in tuple(sys.modules.values()):
        filename = getattr(module, '__file__', None)
        if filename is not None:
            path = Path(filename).resolve()
            if path.is_relative_to(ROOT / 'Python') and path.suffix == '.py':
                assert 'Solution' not in path.name
                pins.setdefault(path.relative_to(ROOT).as_posix(), sha256(path.read_bytes()).hexdigest())
    assert all(sha256((ROOT / path).read_bytes()).hexdigest() == expected for path, expected in pins.items())
    assert sha256(Path(__file__).read_bytes()).hexdigest() == script_hash
    assert all(sha256((ROOT / path).read_bytes()).hexdigest() == expected for path, expected in dependencies.items())
    receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True,
        scope='Finite exhaustive pending-order/map fixtures and isolated whole-controller arithmetic route/progress/counter checks; not a general Lean closure of R7.',
        sourceSha256=pins, scriptSha256=script_hash,
        primitives=primitives, checkerDependenciesSha256=dependencies,
        csharpControllerCases=len(native), pythonControllerCases=2*len(native), bothCoefficientRoutes=True,
        maximumRefinements=max(row['refinements'] for row in native),
        controllerCasesWithRefinement=sum(row['refinements'] > 0 for row in native),
        bothVerificationPolicies=True, bothOrderingAndTableRoutes=True, bothPythonGroupRoutes=True,
        independentExhaustiveCardinalities=True, exactProgressAndMetadataChecked=True,
        csharpTranscriptSha256=sha256(result.stdout.encode('utf8')).hexdigest(), curves=curves)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(receipt, indent=2)+'\n', encoding='utf8')
    print(json.dumps({key: value for key, value in receipt.items() if key not in ['sourceSha256','scriptSha256','recordedAtUtc','scope','curves','csharpTranscriptSha256']}))


if __name__ == '__main__':
    entrypoint(main)
