"""Isolated original admission prefixes; no cryptographic runtime or global runner."""
from __future__ import annotations

import ast
from datetime import UTC, datetime
from hashlib import sha256
import json
import os
import subprocess
import textwrap

from _common import ROOT, entrypoint
from check_schoof_integer_work import method


class SamplingAbort(Exception):
    pass


def command(*args):
    env = os.environ.copy()
    env.update(DOTNET_CLI_HOME=str(ROOT/'.tools/dotnet'),
               DOTNET_CLI_TELEMETRY_OPTOUT='1',DOTNET_SKIP_FIRST_TIME_EXPERIENCE='1')
    result = subprocess.run(list(map(str,args)),cwd=ROOT,env=env,capture_output=True,text=True)
    if result.returncode:
        raise RuntimeError((result.stdout+result.stderr)[-5000:])


def python_prefix(path, function, stop, classical):
    tree = ast.parse((ROOT / path).read_text(encoding='utf8'))
    source = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == function)
    body = []
    for node in source.body:
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            continue
        if stop(node):
            break
        body.append(node)
    assert len(body) == (3 if classical else 5)

    class Instrument(ast.NodeTransformer):
        count = 0

        def visit_BinOp(self, node):
            self.generic_visit(node)
            if isinstance(node.op, ast.Mod) and isinstance(node.right, ast.Name) and node.right.id == 'field':
                self.count += 1
                node.left = ast.Call(ast.Name('observe_discriminant', ast.Load()), [node.left], [])
            return node

    instrument = Instrument()
    body = [instrument.visit(node) for node in body]
    assert instrument.count == 1
    result = 'None' if classical else 'budget'
    code = 'def run(a,b,field,manual_arithmetic=False,matching_budget=None):\n'
    code += textwrap.indent('\n'.join(ast.unparse(ast.fix_missing_locations(node)) for node in body), '    ')
    code += '\n    return ' + result + '\n'
    return compile(code, path + ':admission-prefix', 'exec')


def main():
    sources = ['Python/Set8/schoof.py','Python/Set8/sea.py','CSharp/Set8/Schoof.cs',
               'CSharp/Set8/SeaPointCount.cs','scripts/check_curve_entry_domains.py',
               'scripts/_common.py','scripts/check_schoof_integer_work.py']
    pins = {p:sha256((ROOT/p).read_bytes()).hexdigest() for p in sources}
    classical = python_prefix(sources[0], '_count_points_with_residues',
        lambda n:isinstance(n,ast.If) and isinstance(n.test,ast.Name) and n.test.id == 'odd_primes_only', True)
    sea = python_prefix(sources[1], 'count_points_sea',
        lambda n:isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id == 'root' for t in n.targets), False)
    cs = (ROOT/sources[2]).read_text(encoding='utf8')
    cs = method(cs, '    private static SchoofCount CountWithResidues(')
    cs = cs[cs.index('{')+1:cs.index('        BigInteger bound =')]
    seacs = (ROOT/sources[3]).read_text(encoding='utf8')
    seacs = method(seacs, '    internal static SeaCountResult Count(')
    seacs = seacs[seacs.index('{')+1:seacs.index('        BigInteger root =')]
    rows = []
    for p in [-11,0,2,3,4,5,7,9,17,101]:
        for a,b in [(0,0),(1,1),(-17,23)]:
            for mode in [False,True,None]:
                for manual in [False,True]:
                    rows.append(['classical',str(a),str(b),str(p),mode,manual,None])
                for raw in [None,-1,0,7,2147483647]:
                    rows.append(['sea',str(a),str(b),str(p),mode,True,raw])
    work = ROOT/'outputs/research/curve-entry-domains'
    work.mkdir(parents=True,exist_ok=True)
    project = work/'Entry.csproj'
    project.write_text('''<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType>
<TargetFramework>net10.0</TargetFramework><ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable>
<TreatWarningsAsErrors>true</TreatWarningsAsErrors></PropertyGroup></Project>''',encoding='utf8')
    config = work/'NuGet.Config'
    config.write_text('<configuration><packageSources><clear /></packageSources></configuration>',encoding='utf8')
    program = '''using System.Numerics;
using System.Text.Json;
var rows=JsonDocument.Parse(File.ReadAllText(args[0])).RootElement;
var results=new List<object>();
foreach(var row in rows.EnumerateArray()) {
  Probe.Events.Clear(); Probe.Mode=row[4].ValueKind==JsonValueKind.Null?null:row[4].GetBoolean();
  string status="accepted"; int? budget=null;
  try {
    BigInteger a=BigInteger.Parse(row[1].GetString()!),b=BigInteger.Parse(row[2].GetString()!),p=BigInteger.Parse(row[3].GetString()!);
    int? raw=row[6].ValueKind==JsonValueKind.Null?null:row[6].GetInt32();
    budget=row[0].GetString()=="classical"?Entries.Classical(a,b,p,row[5].GetBoolean()):Entries.Sea(a,b,p,raw);
  } catch(SamplingAbort) { status="sampling"; }
    catch(ArgumentException) { status="rejected"; }
  results.Add(new {status,events=Probe.Events.ToArray(),budget});
}
File.WriteAllText(args[1],JsonSerializer.Serialize(results));
static class Entries {
  internal static int? Classical(BigInteger a,BigInteger b,BigInteger field,bool manualArithmetic) {
CLASSICAL_PREFIX
    return null;
  }
  internal static int? Sea(BigInteger a,BigInteger b,BigInteger field,int? matchingBudget) {
SEA_PREFIX
    return budget;
  }
}
sealed class SamplingAbort:Exception {}
static class Probe {
  internal static readonly List<string> Events=[];
  internal static bool? Mode;
  internal static bool Predicate(bool manual) {
    Events.Add(manual?"predicate:manual":"predicate:reference");
    return Mode??throw new SamplingAbort();
  }
}
static class Arithmetic { internal static bool IsProbablePrime(BigInteger n,bool manual=false)=>Probe.Predicate(manual); }
namespace Set5 { static class Arithmetic { internal static bool IsProbablePrime(BigInteger n,bool manual=false)=>Probe.Predicate(manual); } }
static class NumberTheory {
  internal static BigInteger Mod(BigInteger x,BigInteger p) { Probe.Events.Add("discriminant"); return (x%p+p)%p; }
}
'''.replace('CLASSICAL_PREFIX',cs).replace('SEA_PREFIX',seacs)
    (work/'Program.cs').write_text(program,encoding='utf8')
    (work/'cases.json').write_text(json.dumps(rows),encoding='utf8')
    command('dotnet','restore',project,'--configfile',config,'--verbosity','quiet')
    command('dotnet','build',project,'--no-restore','--verbosity','quiet')
    command('dotnet',work/'bin/Debug/net10.0/Entry.dll',work/'cases.json',work/'results.json')
    native = json.loads((work/'results.json').read_text(encoding='utf8'))
    summaries = dict(accepted=0,rejected=0,sampling=0)
    replay = []
    for row,cs_result in zip(rows,native,strict=True):
        kind,a,b,p,mode,manual,raw = row
        a,b,p = map(int,[a,b,p])
        events = []
        def predicate(value,**keywords):
            assert value == p
            events.append('predicate:manual' if keywords.get('manual',False) else 'predicate:reference')
            if mode is None:
                raise SamplingAbort
            return mode
        def discriminant(value):
            assert value == 4*((a*a)*a)+27*b*b
            events.append('discriminant')
            return value
        namespace = dict(is_probable_prime=predicate,observe_discriminant=discriminant)
        exec(classical if kind == 'classical' else sea,namespace)
        status,budget = 'accepted',None
        try:
            budget = namespace['run'](a,b,p,manual,raw)
        except SamplingAbort:
            status = 'sampling'
        except ValueError:
            status = 'rejected'
        py_result = dict(status=status,events=events,budget=budget)
        assert py_result == cs_result,(row,py_result,cs_result)
        singular = p>=5 and (4*((a*a)*a)+27*b*b)%p == 0
        expected_events = []
        if p>=5:
            if kind == 'sea':
                expected_events.append('discriminant')
            if kind == 'classical' or not singular:
                expected_events.append('predicate:manual' if manual else 'predicate:reference')
                if kind == 'classical' and mode is True:
                    expected_events.append('discriminant')
        expected_status = ('rejected' if p<5 or (kind == 'sea' and singular) else
            'sampling' if mode is None else 'rejected' if not mode or singular or (kind == 'sea' and raw is not None and raw<0) else 'accepted')
        assert events == expected_events and status == expected_status,(row,events,status)
        summaries[status] += 1
        replay.append([row,cs_result,py_result])
    assert pins == {p:sha256((ROOT/p).read_bytes()).hexdigest() for p in sources}
    receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(),passed=True,pureMathematicsOnly=True,
        casesPerHost=len(rows),outcomesPerHost=summaries,sourceSha256=pins,
        fixturesSha256=sha256((work/'cases.json').read_bytes()).hexdigest(),
        replaySha256=sha256(json.dumps(replay,sort_keys=True,separators=(',',':')).encode()).hexdigest(),
        harnessSha256=sha256((work/'Program.cs').read_bytes()).hexdigest(),
        scope='Literal original classical/SEA admission prefixes, signed inputs, source order, predicate false/true/abort, discriminant reachability, configured/default matching budgets and manual/reference field-predicate selection. Field predicate outcomes are injected; this is control/arithmetic correspondence, not a primality distribution or compiler/runtime proof.',
        protectedDraftsImported=False,globalChallengeRunnerUsed=False)
    (ROOT/'docs/benchmarks/curve-entry-domain-routes.json').write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(passed=True,casesPerHost=len(rows),outcomesPerHost=summaries)))


if __name__ == '__main__':
    entrypoint(main)
