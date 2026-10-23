"""Cross-check shared field/whole-fiber eta proposal arithmetic."""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import UTC, datetime
from hashlib import sha256

from _common import ROOT, build_csharp_harness, entrypoint

HARNESS = r"""using System.Numerics;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Cryptopals.Set8;
var method=typeof(SeaElkies).GetMethod("IsogenousCurves",BindingFlags.Static|BindingFlags.NonPublic)!;
var partial=typeof(SeaElkies).GetMethod("Partial",BindingFlags.Static|BindingFlags.NonPublic)!;
var text=new StringBuilder();
int fields=0,rejected=0,domains=0,acceptedDomains=0,split=0;
foreach(int p in new[]{101,103,211}) foreach(int ell in new[]{3,5,7,11,13})
foreach(bool integer in new[]{false,true}) {
    var relation=EtaModular.Generate(ell,integer?null:p);
    var o=SeaProposal.FieldArithmetic(relation,p);
    foreach(var (a,b) in new[]{(2,3),(3,12),(2,4)}) {
        BigInteger denominator=NumberTheory.Mod(4*BigInteger.Pow(a,3)+27*b*b,p);
        if(denominator.IsZero) continue;
        BigInteger j=NumberTheory.Mod(1728*4*BigInteger.Pow(a,3)*NumberTheory.Inverse(denominator,p),p);
        for(int g=1;g<16;++g) {
            foreach(var (dx,dy) in new[]{(0,0),(1,0),(0,1),(2,0),(1,1),(0,2)})
                if(o.Partial(g,j,dx,dy)!=(BigInteger)partial.Invoke(null,new object[]{relation,new BigInteger(g),j,new BigInteger(p),dx,dy})!)
                    throw new ArithmeticException("Stored modular partial mismatch.");
            if(NumberTheory.Mod(j*o.Partial(g,j,0,1),p).IsZero) continue;
            string Original() {
                try {
                    var values=((IEnumerable<(BigInteger A,BigInteger B,BigInteger Sum)>)
                        method.Invoke(null,new object[]{new BigInteger(a),new BigInteger(b),new BigInteger(p),relation,new BigInteger(g)})!).ToArray();
                    return string.Join(";",values.Select(t=>$"{t.A},{t.B},{t.Sum}"));
                } catch(ArgumentException) { return "rejected"; }
                  catch(DivideByZeroException) { return "rejected"; }
            }
            string actual;
            try { var t=SeaProposal.Generic(o,ell,relation.S,new BigInteger(a),new BigInteger(b),new BigInteger(g)); actual=$"{t.A},{t.B},{t.Sum}"; }
            catch(ArgumentException) { actual="rejected"; }
            catch(DivideByZeroException) { actual="rejected"; }
            if(actual!=Original()) throw new ArithmeticException("Generic proposal changed.");
            ++fields; if(actual=="rejected") ++rejected;
            text.Append($"F|{p}|{ell}|{(integer?1:0)}|{a}|{b}|{g}|{actual}\n");
        }
        bool accepted=SeaProposal.AllRootsGuarded(relation,j,p);
        ++domains; if(accepted) ++acceptedDomains;
        var fiber=relation.Specialize(j,p);
        var roots=new List<int>();
        for(int x=0;x<p;++x) {
            BigInteger v=0; for(int k=fiber.Length-1;k>=0;--k) v=NumberTheory.Mod(v*x+fiber[k],p);
            if(v.IsZero) roots.Add(x);
        }
        BigInteger scale=NumberTheory.Mod(j*NumberTheory.Inverse(j-1728,p),p);
        bool every=true;
        foreach(int x in roots) {
            try { SeaProposal.Generic(o,ell,relation.S,-3*scale,-2*scale,new BigInteger(x)); }
            catch(ArgumentException) { every=false; }
            catch(DivideByZeroException) { every=false; }
        }
        if(accepted && !every) throw new ArithmeticException("Whole-fiber unit guard missed a rational rejection.");
        if(roots.Count==ell+1) { ++split; if(accepted!=every) throw new ArithmeticException("Split-fiber unit guard differs from all roots."); }
        text.Append($"Q|{p}|{ell}|{(integer?1:0)}|{a}|{b}|{(accepted?1:0)}\n");
    }
}
foreach(bool integer in new[]{false,true}) foreach(int j in new[]{3,10,22}) {
    int p=103,ell=3;
    var relation=EtaModular.Generate(ell,integer?null:p);
    var ops=SeaProposal.FieldArithmetic(relation,p);
    var fiber=relation.Specialize(j,p);
    var roots=new List<int>();
    for(int x=0;x<p;++x) {
        BigInteger v=0; for(int k=fiber.Length-1;k>=0;--k) v=NumberTheory.Mod(v*x+fiber[k],p);
        if(v.IsZero) roots.Add(x);
    }
    if(roots.Count!=ell+1) throw new ArithmeticException("Pinned split fixture changed.");
    BigInteger scale=NumberTheory.Mod(j*NumberTheory.Inverse(j-1728,p),p);
    bool every=true;
    foreach(int x in roots) {
        try { SeaProposal.Generic(ops,ell,relation.S,-3*scale,-2*scale,new BigInteger(x)); }
        catch(ArgumentException) { every=false; }
        catch(DivideByZeroException) { every=false; }
    }
    bool accepted=SeaProposal.AllRootsGuarded(relation,j,p);
    if(accepted!=every || accepted!=(j!=3)) throw new ArithmeticException("Split guard completeness changed.");
    ++split; ++domains; if(accepted) ++acceptedDomains;
    text.Append($"S|{p}|{j}|{(integer?1:0)}|{(accepted?1:0)}\n");
}
Console.WriteLine(JsonSerializer.Serialize(new {fields,rejected,domains,acceptedDomains,split,
    transcriptSha256=Convert.ToHexStringLower(SHA256.HashData(Encoding.ASCII.GetBytes(text.ToString())))}));
"""


def python_checks() -> dict:
    sys.path.insert(0, str(ROOT))
    from Python.Set8.eta_modular import eta_modular_relation
    from Python.Set8.number_theory import inverse
    from Python.Set8.sea_elkies import _isogenous_curves, _partial
    from Python.Set8.sea_proposal import all_roots_guarded, field_arithmetic, generic_proposal

    transcript = sha256()
    fields = rejected = domains = accepted_domains = split = 0
    for p in (101, 103, 211):
        for ell in (3, 5, 7, 11, 13):
            for integer in (False, True):
                relation = eta_modular_relation(ell, modulus=None if integer else p)
                ops = field_arithmetic(relation, p)
                for a, b in ((2, 3), (3, 12), (2, 4)):
                    denominator = (4 * a**3 + 27 * b*b) % p
                    if not denominator:
                        continue
                    j = 1728 * 4 * a**3 * inverse(denominator, p) % p
                    for g in range(1, 16):
                        for dx, dy in ((0, 0), (1, 0), (0, 1), (2, 0), (1, 1), (0, 2)):
                            assert ops.partial(g, j, dx, dy) == _partial(relation, g, j, p, dx, dy)
                        if not j * ops.partial(g, j, 0, 1) % p:
                            continue
                        try:
                            expected = ";".join(",".join(map(str, t)) for t in _isogenous_curves(a, b, p, relation, g))
                        except (ValueError, ZeroDivisionError):
                            expected = "rejected"
                        try:
                            actual = ",".join(map(str, generic_proposal(ops, ell, relation.s, a, b, g)))
                        except (ValueError, ZeroDivisionError):
                            actual = "rejected"
                        assert actual == expected, (p, ell, integer, a, b, g, expected, actual)
                        fields += 1
                        rejected += actual == "rejected"
                        transcript.update(f"F|{p}|{ell}|{int(integer)}|{a}|{b}|{g}|{actual}\n".encode("ascii"))
                    accepted = all_roots_guarded(relation, j, p)
                    domains += 1
                    accepted_domains += accepted
                    fiber = relation.specialize(j, p)
                    roots = []
                    for x in range(p):
                        v = 0
                        for coefficient in reversed(fiber):
                            v = (v*x + coefficient) % p
                        if not v:
                            roots.append(x)
                    scale = j * inverse(j - 1728, p) % p
                    every = True
                    for x in roots:
                        try:
                            generic_proposal(ops, ell, relation.s, -3*scale, -2*scale, x)
                        except (ValueError, ZeroDivisionError):
                            every = False
                    assert not accepted or every
                    if len(roots) == ell+1:
                        split += 1
                        assert accepted == every
                    transcript.update(f"Q|{p}|{ell}|{int(integer)}|{a}|{b}|{int(accepted)}\n".encode("ascii"))
    for integer in (False, True):
        for j in (3, 10, 22):
            p, ell = 103, 3
            relation = eta_modular_relation(ell, modulus=None if integer else p)
            ops = field_arithmetic(relation, p)
            fiber = relation.specialize(j, p)
            roots = []
            for x in range(p):
                v = 0
                for coefficient in reversed(fiber):
                    v = (v*x + coefficient) % p
                if not v:
                    roots.append(x)
            assert len(roots) == ell+1
            scale = j * inverse(j - 1728, p) % p
            every = True
            for x in roots:
                try:
                    generic_proposal(ops, ell, relation.s, -3*scale, -2*scale, x)
                except (ValueError, ZeroDivisionError):
                    every = False
            accepted = all_roots_guarded(relation, j, p)
            assert accepted == every == (j != 3)
            split += 1
            domains += 1
            accepted_domains += accepted
            transcript.update(f"S|{p}|{j}|{int(integer)}|{int(accepted)}\n".encode("ascii"))
    return dict(fields=fields, rejected=rejected, domains=domains,
                acceptedDomains=accepted_domains, split=split, transcriptSha256=transcript.hexdigest())


def main() -> None:
    protected = ROOT / "outputs/research/schoof-resource-count/bin/Debug/net10.0/Harness.dll"
    original = sha256(protected.read_bytes()).hexdigest() if protected.exists() else None
    python = python_checks()
    assembly, environment = build_csharp_harness("sea-quotient-domain", HARNESS)
    result = subprocess.run(["dotnet", str(assembly)], cwd=ROOT, env=environment,
                            capture_output=True, text=True, check=True)
    csharp = json.loads(result.stdout)
    assert python == csharp, (python, csharp)
    if original is not None:
        assert sha256(protected.read_bytes()).hexdigest() == original
    sources = ["Python/Set8/sea_proposal.py", "Python/Set8/sea_elkies.py", "Python/Set8/eta_modular.py",
               "Python/Set8/schoof.py", "CSharp/Set8/SeaProposal.cs", "CSharp/Set8/SeaElkies.cs",
               "CSharp/Set8/EtaModular.cs", "CSharp/Set8/Schoof.cs", "scripts/check_sea_quotient_domain.py"]
    report = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, python=python, csharp=csharp,
                  testedAssemblySha256=sha256(assembly.read_bytes()).hexdigest(),
                  sourceSha256={p: sha256((ROOT/p).read_bytes()).hexdigest() for p in sources})
    output = ROOT / "docs/benchmarks/sea-quotient-domain-host-routes.json"
    output.write_text(json.dumps(report, indent=2)+"\n", encoding="utf-8")
    print(f"Both hosts pass {python['fields']} field programs and {python['domains']} quotient domains.")
    print(output.relative_to(ROOT))


if __name__ == "__main__":
    entrypoint(main)
