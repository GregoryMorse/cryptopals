"""Check original public manual/reference counter routes in an isolated arithmetic harness."""
from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime
from hashlib import sha256
import json
from unittest.mock import patch

from _common import ROOT, entrypoint
import check_schoof_counter_boundary_work as boundary
from check_schoof_integer_work import method
from check_schoof_newton_cache_work import command
from Python.Set8 import schoof, schoof_primes
from Python.Set8.division_polynomials import division_polynomial, division_polynomial_division_free


def harness(work):
    project, config = boundary.harness(work)
    path = work / 'Program.cs'
    text = path.read_text(encoding='utf8')
    source = (ROOT / 'CSharp/Set8/Schoof.cs').read_text(encoding='utf8')
    # Public wrappers are retained literally. Instrument only the isolated copy.
    original = method(source, '    internal static int TraceModPrime(')
    assert text.count(original) == 1
    text = text.replace(original, original.replace('TraceModPrime(', 'TraceModPrimeCore(', 1) + '''
    internal static int TraceModPrime(BigInteger a,BigInteger b,BigInteger field,int ell) {
        Observe.Add("begin",ell); Observe.InResidue=true;
        int result;
        try { result=TraceModPrimeCore(a,b,field,ell); }
        finally { Observe.InResidue=false; }
        Observe.Add("residue",ell,result); return result;
    }
''')
    start = text.index('internal static SchoofCount Run(')
    end = text.index('\n}\nstatic class Observe', start)
    wrappers = source[source.index('    internal static SchoofCount Count('):source.index('    internal static SchoofCount CountWithLevelThreeElkies(')]
    text = text[:start] + wrappers + '''
internal static SchoofCount Run(BigInteger a,BigInteger b,BigInteger p,bool elementary,bool odd,bool callback,bool manual) {
  Observe.Manual=manual; Observe.Odd=odd;
  Action<int,int>? progress=callback?(q,r)=>Observe.Add("callback",q,r):null;
  return odd ? CountOdd(a,b,p,progress,manual) : elementary
      ? CountElementary(a,b,p,progress,manual) : Count(a,b,p,progress,manual);
}
''' + text[end:]
    text = text.replace('static class Observe {', 'static class Observe {\n  internal static bool Manual,Odd;')
    text = text.replace('if (TrialPrime(candidate)) return candidate;', '''if (TrialPrime(candidate)) {
                Observe.Add("boundedSearch",previous,candidate);
                if(!Observe.Odd) Observe.Add("search",previous,candidate);
                return candidate;
            }''')
    text = text.replace('if (value < 2) return false;', 'Observe.Add("candidate",value); if (value < 2) return false;', 1)
    needle = '    private static int NextPrime(int value)\n    {'
    assert text.count(needle) == 1
    text = text.replace(needle, needle + '\n        if(Observe.Manual) throw new ArithmeticException("Manual route called reference prime search.");')
    text = text.replace('Observe.Add("predicate",value);', 'Observe.Add("predicate",value); Observe.Add("predicateRoute",manual?1:0);')
    needle = 'row[3].GetBoolean(),row[4].GetBoolean(),row[5].GetBoolean());'
    assert text.count(needle) == 1
    text = text.replace(needle, 'row[3].GetBoolean(),row[4].GetBoolean(),row[5].GetBoolean(),row[6].GetBoolean());')
    text = text.replace('BigInteger.Pow(', 'ReferencePower.Pow(')
    needle = '    var replies=new List<object>();'
    assert text.count(needle) == 1
    text = text.replace(needle, '''    Observe.Manual=false;
    foreach(int p in new[]{5,7,17,59,101})
      foreach(int q in new[]{1,3,5,7,11}) {
        var manualPolys=new DivisionPolynomials(p,-17,23);
        var referencePolys=new DivisionPolynomials(p,-17,23,referencePowers:true);
        if(!manualPolys.Odd(q).SequenceEqual(referencePolys.Odd(q)) ||
           !manualPolys.OddDivisionFree(q).SequenceEqual(referencePolys.OddDivisionFree(q)))
          throw new ArithmeticException("Manual/reference fixed-power polynomial mismatch.");
      }
''' + needle)
    text += '''
static class ReferencePower {
    internal static BigInteger Pow(BigInteger value,int exponent) {
        if(Observe.Manual) throw new ArithmeticException("Manual route called library power.");
        return BigInteger.Pow(value,exponent);
    }
}
'''
    path.write_text(text, encoding='utf8')
    return project, config


def python_run(row):
    a, b, p = map(int, row[:3])
    elementary, odd, callback, manual = row[3:]
    events = []

    def emit(kind, *values):
        events.append(dict(kind=kind, values=list(map(str, values))))

    original_trace, original_inverse = schoof._trace_mod_prime, schoof.inverse
    original_predicate, original_next = schoof.is_probable_prime, schoof._next_prime
    original_bounded, original_trial = schoof_primes.next_prime, schoof_primes.trial_prime
    original_root, original_shifted, original_reference = schoof.integer_sqrt_manual, schoof.integer_root, schoof.isqrt

    def root(value):
        emit('root', value)
        return original_root(value)

    def shifted(value, degree):
        emit('root', value)
        return original_shifted(value, degree)

    def reference_root(value):
        assert not manual, 'Manual route called library square root'
        emit('root', value)
        return original_reference(value)

    def predicate(value, **keywords):
        emit('predicate', value)
        emit('predicateRoute', int(keywords.get('manual', False)))
        return original_predicate(value, **keywords)

    def legacy_next(value):
        assert not manual, 'Manual route called reference prime search'
        result = original_next(value)
        emit('search', value, result)
        return result

    def bounded_next(value):
        result = original_bounded(value)
        emit('boundedSearch', value, result)
        if not odd:
            emit('search', value, result)
        return result

    def trial(value):
        emit('candidate', value)
        return original_trial(value)

    def inverse(value, modulus):
        emit('inverse', value, modulus)
        return original_inverse(value, modulus)

    def trace(x, y, field, ell):
        emit('begin', ell)
        with patch.object(schoof, 'inverse', original_inverse):
            result = original_trace(x, y, field, ell)
        emit('residue', ell, result)
        return result

    function = schoof.count_points_schoof_odd if odd else schoof.count_points_schoof_elementary if elementary else schoof.count_points_schoof
    with patch.multiple(schoof, integer_sqrt_manual=root, integer_root=shifted, isqrt=reference_root,
                        is_probable_prime=predicate, _next_prime=legacy_next, next_prime_manual=bounded_next,
                        inverse=inverse, _trace_mod_prime=trace), patch.multiple(schoof_primes, next_prime=bounded_next, trial_prime=trial):
        try:
            result = function(a, b, p, (lambda q, r: emit('callback', q, r)) if callback else None, manual=manual)
        except ValueError:
            return dict(status='rejected', events=events)
    return dict(status='ok', order=str(result.order), trace=str(result.trace), modulus=str(result.modulus),
                residues=[list(value) for value in result.residues], events=events)


def main():
    sources = sorted(set(boundary.SOURCES) | {'scripts/check_schoof_manual_counter_routes.py', 'scripts/_common.py'})
    pins = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in sources}
    for field in (5, 7, 17, 59, 101):
        for index in (1, 3, 5, 7, 11):
            for function in (division_polynomial, division_polynomial_division_free):
                assert function(index, -17, 23, field) == function(index, -17, 23, field, reference_powers=True)
    rows = [row + [manual] for row in boundary.matrix() if not (row[3] and row[4]) for manual in (False, True)]
    work = ROOT / 'outputs/research/schoof-manual-counter-routes'
    work.mkdir(parents=True, exist_ok=True)
    project, config = harness(work)
    input_path, output_path = work / 'cases.json', work / 'replies.json'
    input_path.write_text(json.dumps(rows), encoding='utf8')
    command('dotnet', 'restore', project, '--configfile', config, '--verbosity', 'quiet')
    command('dotnet', 'build', project, '--no-restore', '--verbosity', 'quiet')
    command('dotnet', work / 'bin/Debug/net10.0/CounterMath.dll', input_path, output_path)
    native = json.loads(output_path.read_text(encoding='utf8'))
    totals = {host: Counter() for host in ('csharp', 'python')}
    replay, references = [], {}
    for row, cs in zip(rows, native, strict=True):
        py = python_run(row)
        for host, response in [('csharp', cs), ('python', py)]:
            boundary.verify(row[:6], response, host == 'csharp', totals[host])
            routes = boundary.events(response, 'predicateRoute')
            if row[6]:
                assert routes == ([[1]] if int(row[2]) >= 5 else [])
            bounded = boundary.events(response, 'boundedSearch')
            candidates = [value[0] for value in boundary.events(response, 'candidate')]
            if bounded:
                assert candidates == list(range(3, bounded[-1][1] + 1))
            elif row[6] or row[4]:
                assert response['status'] == 'rejected'
            else:
                assert not candidates
        public = [{key: value for key, value in reply.items() if key != 'events'} for reply in (cs, py)]
        assert public[0] == public[1]
        key = tuple(row[:6])
        if not row[6]:
            references[key] = public[0]
        else:
            assert references[key] == public[0]
        replay.append([row, cs, py])
    assert pins == {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in sources}
    receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, pureMathematicsOnly=True,
        casesPerHost=len(rows), manualCasesPerHost=sum(row[6] for row in rows),
        csharpPolynomialPowerComparisons=50, pythonPolynomialPowerComparisons=50, totals=totals, sourceSha256=pins,
        replaySha256=sha256(json.dumps(replay, sort_keys=True, separators=(',', ':')).encode()).hexdigest(),
        fixturesSha256=sha256(input_path.read_bytes()).hexdigest(), harnessSha256=sha256((work / 'Program.cs').read_bytes()).hexdigest(),
        scope='Actual original public manual/reference wrappers, actual torsion residues, independent small-curve enumeration, both bounds, leading-two/odd policies, characteristic skips/final unused search, exact contiguous candidate tests, root lifetimes and callbacks. Manual Python isqrt/reference search and manual C# reference search/BigInteger.Pow are forbidden in the isolated run. C# field admission remains an explicitly isolated exact trial predicate; field-primality distribution/ABI and full-size performance are not certified.',
        protectedDraftsImported=False, globalChallengeRunnerUsed=False)
    (ROOT / 'docs/benchmarks/schoof-manual-counter-routes.json').write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
    print(json.dumps(dict(passed=True, casesPerHost=len(rows), manualCasesPerHost=receipt['manualCasesPerHost'])))


if __name__ == '__main__':
    entrypoint(main)
