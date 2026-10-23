"""Compare both manual SEA root programs with exhaustive small-field roots.

Includes bounded nonresidue exhaustion, negative representatives, canonical
root signs and both prime residue classes. The C# harness is isolated.
"""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import UTC, datetime
from hashlib import sha256

from _common import ROOT, build_csharp_harness, entrypoint

PRIMES = (2, 3, 5, 7, 13, 17, 41, 97, 257, 1009)
HARNESS = r"""using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Cryptopals.Set8;
var text=new StringBuilder();
int cases=0, exhausted=0, absent=0;
foreach(int p in new[]{2,3,5,7,13,17,41,97,257,1009}) {
    var roots=new Dictionary<int,int>();
    for(int x=0;x<p;++x) roots[x*x%p]=Math.Min(x,p-x);
    var budgets=new SortedSet<int>{-1,0,1,2,(int)new BigInteger(p).GetBitLength(),p};
    foreach(int budget in budgets) {
        bool available=false;
        for(int candidate=2;candidate<p && (budget<0 || candidate<2+budget);++candidate)
            if(!roots.ContainsKey(candidate)) { available=true; break; }
        for(int value=0;value<p;++value) foreach(int shift in new[]{0,-3*p}) {
            bool hasRoot=roots.TryGetValue(value,out int expectedRoot);
            bool expectExhaustion=p!=2 && value!=0 && hasRoot && p%4!=3 && !available;
            string expected=expectExhaustion?"exhausted":hasRoot?expectedRoot.ToString():"none";
            string actual;
            try {
                var result=PrimeField.SquareRootManual(value+shift,p,budget<0?null:budget);
                actual=result?.ToString()??"none";
            } catch(SquareRootSearchExhausted) { actual="exhausted"; }
            if(actual!=expected) throw new ArithmeticException($"p={p},budget={budget},value={value+shift}: {actual}!={expected}");
            ++cases;
            if(actual=="exhausted") ++exhausted;
            if(actual=="none") ++absent;
            text.Append($"{p}|{budget}|{value+shift}|{actual}\n");
        }
    }
}
Console.WriteLine(JsonSerializer.Serialize(new {
    cases,exhausted,absent,
    transcriptSha256=Convert.ToHexStringLower(SHA256.HashData(Encoding.ASCII.GetBytes(text.ToString())))
}));
"""


def python_checks() -> dict[str, int | str]:
    sys.path.insert(0, str(ROOT))
    from Python.Set8.prime_field import SquareRootSearchExhausted, square_root_manual

    transcript = sha256()
    cases = exhausted = absent = 0
    for p in PRIMES:
        roots = {x * x % p: min(x, p - x) for x in range(p)}
        for budget in sorted({-1, 0, 1, 2, p.bit_length(), p}):
            available = any(
                candidate not in roots
                for candidate in range(2, p if budget < 0 else min(p, 2 + budget))
            )
            for value in range(p):
                for shift in (0, -3 * p):
                    expect_exhaustion = (
                        p != 2 and value != 0 and value in roots
                        and p % 4 != 3 and not available
                    )
                    expected = (
                        "exhausted" if expect_exhaustion else
                        str(roots[value]) if value in roots else "none"
                    )
                    try:
                        result = square_root_manual(
                            value + shift, p,
                            nonresidue_budget=None if budget < 0 else budget,
                        )
                        actual = "none" if result is None else str(result)
                    except SquareRootSearchExhausted:
                        actual = "exhausted"
                    if actual != expected:
                        raise AssertionError((p, budget, value + shift, expected, actual))
                    cases += 1
                    exhausted += actual == "exhausted"
                    absent += actual == "none"
                    transcript.update(f"{p}|{budget}|{value+shift}|{actual}\n".encode("ascii"))
    return {
        "cases": cases, "exhausted": exhausted, "absent": absent,
        "transcriptSha256": transcript.hexdigest(),
    }


def main() -> None:
    protected = ROOT / "outputs/research/schoof-resource-count/bin/Debug/net10.0/Harness.dll"
    original = sha256(protected.read_bytes()).hexdigest() if protected.exists() else None
    python = python_checks()
    assembly, environment = build_csharp_harness("sea-square-root-parity", HARNESS)
    result = subprocess.run(
        ["dotnet", str(assembly)], cwd=ROOT, env=environment,
        check=True, capture_output=True, text=True,
    )
    csharp = json.loads(result.stdout)
    if python != csharp:
        raise AssertionError((python, csharp))
    if original is not None and sha256(protected.read_bytes()).hexdigest() != original:
        raise AssertionError("Protected Schoof benchmark assembly changed")
    sources = [
        "Python/Set8/prime_field.py", "Python/Set8/number_theory.py",
        "CSharp/Set8/PrimeField.cs", "CSharp/Set8/NumberTheory.cs",
        "scripts/check_sea_square_roots.py",
    ]
    report = {
        "recordedAtUtc": datetime.now(UTC).isoformat(), "passed": True,
        "scope": "Both actual manual programs versus exhaustive root maps; regression, not a general proof",
        "primes": list(PRIMES), "python": python, "csharp": csharp,
        "testedAssemblySha256": sha256(assembly.read_bytes()).hexdigest(),
        "sourceSha256": {
            path: sha256((ROOT / path).read_bytes()).hexdigest() for path in sources
        },
    }
    output = ROOT / "docs/benchmarks/sea-square-root-host-routes.json"
    output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Both hosts pass {python['cases']} cases, including {python['exhausted']} bounded exhaustions.")
    print(output.relative_to(ROOT))


if __name__ == "__main__":
    entrypoint(main)
