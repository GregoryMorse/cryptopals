"""Check only finite-group arithmetic, with an explicitly isolated C# source list."""
from __future__ import annotations

from datetime import UTC, datetime
from hashlib import sha256
import json
from math import gcd, isqrt
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest.mock import patch
import xml.etree.ElementTree as ET

from _common import ROOT, entrypoint, tool_environment

SOURCES = ['Python/Set8/number_theory.py', 'CSharp/Set8/NumberTheory.cs',
           'CSharp/Set8/OrderCertificate.cs', 'CSharp/NuGet.Config',
           'scripts/check_prime_power_group_routes.py']
TARGET = ROOT/'docs/benchmarks/group-prime-power-routes.json'
PROGRAM = r'''using System.Numerics;
using System.Text.Json;
using Cryptopals.Set8;

using JsonDocument input = JsonDocument.Parse(File.ReadAllText(args[0]));
int cases = 0, localCases = 0;
foreach (JsonElement item in input.RootElement.GetProperty("cases").EnumerateArray())
{
    BigInteger basis = BigInteger.Parse(item.GetProperty("base").GetString()!);
    BigInteger target = BigInteger.Parse(item.GetProperty("target").GetString()!);
    BigInteger modulus = BigInteger.Parse(item.GetProperty("modulus").GetString()!);
    BigInteger order = BigInteger.Parse(item.GetProperty("order").GetString()!);
    BigInteger expected = BigInteger.Parse(item.GetProperty("expected").GetString()!);
    (int Radix, int Exponent)[] factors = item.GetProperty("factors").EnumerateArray()
        .Select(pair => (pair[0].GetInt32(), pair[1].GetInt32())).ToArray();
    foreach (bool manual in new[] { false, true })
    {
        if (NumberTheory.PohligHellman(basis, target, modulus, order, factors, manual) != expected)
            throw new InvalidOperationException("General reconstruction mismatch.");
        foreach ((int radix, int exponent) in factors)
        {
            BigInteger power = BigInteger.One;
            for (int i = 0; i < exponent; i++) power *= radix;
            if (NumberTheory.PrimePowerLog(basis, target, modulus, order, radix, exponent, manual) != expected % power)
                throw new InvalidOperationException("Digit lifting mismatch.");
            localCases++;
        }
        if (item.GetProperty("squarefree").GetBoolean() &&
            NumberTheory.PohligHellmanSquareFree(basis, NumberTheory.Mod(target, modulus),
                modulus, factors.Select(pair => pair.Radix).ToArray(), manual) != expected)
            throw new InvalidOperationException("Preserved square-free route mismatch.");
        cases++;
    }
}
int invalid = 0;
bool Rejects(Action action)
{
    try { action(); return false; }
    catch (ArgumentException) { return true; }
    catch (InvalidOperationException) { return true; }
}
foreach (bool manual in new[] { false, true })
{
    Action[] controls = [
        () => NumberTheory.PohligHellman(2, 1, 1, 1, [], manual),
        () => NumberTheory.PohligHellman(2, 1, 7, 0, [], manual),
        () => NumberTheory.PohligHellman(2, 2, 7, 3, [(2, 1)], manual),
        () => NumberTheory.PohligHellman(2, 3, 7, 3, [(3, 1)], manual),
        () => NumberTheory.PrimePowerLog(2, 4, 7, 3, 1, 1, manual),
        () => NumberTheory.PrimePowerLog(2, 4, 7, 3, 3, -1, manual),
        () => NumberTheory.PrimePowerLog(2, 4, 7, 3, 2, 2, manual),
        () => NumberTheory.PrimePowerLog(2, 0, 7, 3, 3, 1, manual)
    ];
    foreach (Action control in controls)
    {
        if (!Rejects(control)) throw new InvalidOperationException("Invalid input accepted.");
        invalid++;
    }
    JsonElement wide = input.RootElement.GetProperty("wideProbe");
    bool exactRejection = false;
    try
    {
        NumberTheory.BabyStepGiantStep(BigInteger.Parse(wide.GetProperty("base").GetString()!),
            BigInteger.Parse(wide.GetProperty("target").GetString()!), int.MaxValue,
            BigInteger.Parse(wide.GetProperty("modulus").GetString()!), manual);
    }
    catch (ArgumentException error) when (error.GetType() == typeof(ArgumentException) &&
        error.Message == "Discrete logarithm does not exist.") { exactRejection = true; }
    if (!exactRejection) throw new InvalidOperationException("Last giant probe overflowed or accepted.");
}
Console.WriteLine(JsonSerializer.Serialize(new { passed=true, cases, localCases, invalid,
    wideLastProbeRejections=2, sourceFiles=2, globalChallengeProjectBuilt=false }));
'''


def factors_of(order):
    factors = []
    divisor = 2
    while divisor*divisor <= order:
        exponent = 0
        while order % divisor == 0:
            exponent += 1
            order //= divisor
        if exponent:
            factors.append((divisor, exponent))
        divisor += 1
    if order > 1:
        factors.append((order, 1))
    return factors


def exact_small_order(base, modulus):
    value = 1
    for exponent in range(1, modulus+1):
        value = value*base % modulus
        if value == 1:
            return exponent
    raise AssertionError('Unit order did not complete in finite group')


def method_block(source, name):
    start = source.rfind('\n', 0, source.index('BigInteger '+name))+1
    opening = source.index('{', start)
    depth = 1
    end = opening+1
    while depth:
        depth += (source[end] == '{')-(source[end] == '}')
        end += 1
    return source[start:end]


def main():
    sys.path.insert(0,str(ROOT))
    from Python.Set8 import number_theory as arithmetic
    pins = {path:sha256((ROOT/path).read_bytes()).hexdigest() for path in SOURCES}
    cases = []
    for modulus in [2,3,5,7,8,9,11,13,15,16,17,19,23,25,27,29,31,32,35,37,41,43,49,64]:
        for basis in range(1,modulus):
            if gcd(basis,modulus) != 1:
                continue
            order = exact_small_order(basis,modulus)
            factors = factors_of(order)
            for exponent in range(order):
                cases.append(dict(base=str(basis),target=str(pow(basis,exponent,modulus)),
                    modulus=str(modulus),order=str(order),expected=str(exponent),factors=factors,
                    squarefree=order==modulus-1 and order>1 and all(e==1 for _,e in factors)))
    for modulus,basis in [(97,5),(257,3),(81,2)]:
        order = exact_small_order(basis,modulus)
        factors = factors_of(order)
        variants = [factors, factors+[(2,0)], factors+factors[:1]]
        if order%16==0:
            variants.append([(4,2)]+[(q,e) for q,e in factors if q!=2]+[(2,e) for q,e in factors if q==2])
        for factor_list in variants:
            for exponent in [0,1,order//2,order-1]:
                cases.append(dict(base=str(basis-modulus),target=str(pow(basis,exponent,modulus)-modulus),
                    modulus=str(modulus),order=str(order),expected=str(exponent),factors=factor_list,squarefree=False))
    local_cases = 0
    # Deny every native helper on the proof-bearing route; expected results
    # come from independently enumerated full unit groups, not this solver.
    def denied(*_):
        raise AssertionError('Native power/gcd/root used on manual route')
    for manual in [False,True]:
        def verify_cases():
            nonlocal local_cases
            for item in cases:
                basis,target,modulus,order,expected = [int(item[key]) for key in ['base','target','modulus','order','expected']]
                assert arithmetic.pohlig_hellman(basis,target,modulus,order,item['factors'],manual=manual)==expected
                for radix,exponent in item['factors']:
                    assert arithmetic.prime_power_log(basis,target,modulus,order,radix,exponent,manual=manual)==expected%(radix**exponent)
                    local_cases += 1
                if item['squarefree']:
                    assert arithmetic.pohlig_hellman_squarefree(basis,target%modulus,modulus,[q for q,_ in item['factors']],manual=manual)==expected
        if manual:
            with patch.object(arithmetic,'pow',denied,create=True),patch.object(arithmetic,'gcd',denied),patch.object(arithmetic,'isqrt',denied):
                verify_cases()
        else:
            verify_cases()
    controls = [
        lambda m: arithmetic.pohlig_hellman(2,1,1,1,[],manual=m),
        lambda m: arithmetic.pohlig_hellman(2,1,7,0,[],manual=m),
        lambda m: arithmetic.pohlig_hellman(2,2,7,3,[(2,1)],manual=m),
        lambda m: arithmetic.pohlig_hellman(2,3,7,3,[(3,1)],manual=m),
        lambda m: arithmetic.prime_power_log(2,4,7,3,1,1,manual=m),
        lambda m: arithmetic.prime_power_log(2,4,7,3,3,-1,manual=m),
        lambda m: arithmetic.prime_power_log(2,4,7,3,2,2,manual=m),
        lambda m: arithmetic.prime_power_log(2,0,7,3,3,1,manual=m),
    ]
    for manual in [False,True]:
        for control in controls:
            try:
                control(manual)
            except (ValueError,ArithmeticError):
                pass
            else:
                raise AssertionError('Invalid mathematical input accepted')
    wide_modulus,wide_base = 2**61-1,37
    certified_order = wide_modulus-1
    complete_factors = factors_of(certified_order)
    assert pow(wide_base,certified_order,wide_modulus)==1 and gcd(wide_base,wide_modulus)==1
    for prime,_ in complete_factors:
        while certified_order%prime==0 and pow(wide_base,certified_order//prime,wide_modulus)==1:
            certified_order //= prime
    width = isqrt(2**31-1)+1
    assert certified_order>width**2
    wide = dict(base=str(wide_base),target=str(pow(wide_base,width**2,wide_modulus)),modulus=str(wide_modulus),
        exactOrder=str(certified_order),firstExcludedExponent=width**2)
    payload = json.dumps(dict(cases=cases,wideProbe=wide),separators=(',',':'))
    source = (ROOT/'CSharp/Set8/OrderCertificate.cs').read_text(encoding='utf8')
    blocks = {name:method_block(source,name) for name in ['IntegerSqrt','IntegerSqrtManual','IntegerSqrtFrom']}
    roots = 'using System.Numerics;\nnamespace Cryptopals.Set8;\ninternal static class OrderCertificates\n{\n'+'\n\n'.join(blocks.values())+'\n}\n'
    environment = tool_environment()
    parent = ROOT/'outputs/research/group-prime-power-routes'
    parent.mkdir(parents=True,exist_ok=True)
    logs = {}
    with tempfile.TemporaryDirectory(prefix='isolated-',dir=parent) as directory:
        folder = Path(directory)
        (folder/'Program.cs').write_text(PROGRAM,encoding='utf8')
        (folder/'IntegerRoots.cs').write_text(roots,encoding='utf8')
        (folder/'cases.json').write_text(payload,encoding='utf8')
        project = ET.Element('Project',Sdk='Microsoft.NET.Sdk')
        properties = ET.SubElement(project,'PropertyGroup')
        for key,value in {'OutputType':'Exe','TargetFramework':'net10.0','ImplicitUsings':'enable',
                'Nullable':'enable','TreatWarningsAsErrors':'true','EnableDefaultCompileItems':'false'}.items():
            ET.SubElement(properties,key).text=value
        items=ET.SubElement(project,'ItemGroup')
        for file in ['Program.cs','IntegerRoots.cs',str(ROOT/'CSharp/Set8/NumberTheory.cs')]:
            ET.SubElement(items,'Compile',Include=file)
        project_path=folder/'Check.csproj'
        ET.ElementTree(project).write(project_path,encoding='utf-8')
        environment['APPDATA']=str(folder/'appdata')
        environment['NUGET_PACKAGES']=str(folder/'packages')
        for name,command in [
            ('restore',['dotnet','restore',str(project_path),'--configfile',str(ROOT/'CSharp/NuGet.Config')]),
            ('build',['dotnet','build',str(project_path),'--no-restore','--nologo']),
            ('run',['dotnet',str(folder/'bin/Debug/net10.0/Check.dll'),str(folder/'cases.json')]),
        ]:
            completed=subprocess.run(command,cwd=ROOT,env=environment,capture_output=True,text=True,encoding='utf8')
            logs[name]=completed.stdout+completed.stderr
            if completed.returncode:
                raise RuntimeError(name+': '+logs[name][-5000:])
        csharp=json.loads(logs['run'].strip())
        assert csharp['passed'] and csharp['cases']==2*len(cases) and csharp['localCases']==local_cases
    assert not folder.exists()
    assert pins=={path:sha256((ROOT/path).read_bytes()).hexdigest() for path in SOURCES}
    receipt=dict(recordedAtUtc=datetime.now(UTC).isoformat(),passed=True,pureArithmeticOnly=True,
        sourceSha256=pins,caseCount=len(cases),pythonReconstructions=2*len(cases),pythonLocalResidues=local_cases,
        csharp=csharp,manualPythonNativeHelpersDenied=True,
        extractedRootMethodSha256={name:sha256(block.encode()).hexdigest() for name,block in blocks.items()},
        rootExtractionScope='Literal method blocks after text newline normalization; no curve, primality, protocol or protected source is compiled.',
        inputSha256=sha256(payload.encode()).hexdigest(),harnessSha256=sha256(PROGRAM.encode()).hexdigest(),
        compilerLogSha256={name:sha256(log.encode()).hexdigest() for name,log in logs.items()},
        compilerSummary='Isolated two-source arithmetic build; warnings treated as errors.',
        wideProbe=wide,globalChallengeProjectBuilt=False,protectedSourceCompiled=False,
        temporaryHarnessAndInputsRemoved=True,completeGoal=False)
    TARGET.write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(passed=True,cases=len(cases),pythonReconstructions=2*len(cases),
        localResidues=local_cases,csharp=csharp,temporaryHarnessRemoved=True)))


if __name__=='__main__':
    entrypoint(main)
