"""Literal polynomial gcd/inverse traces and their proved arithmetic budgets."""

# Exact native slices and the isolated harness retain readable C# statements.
# ruff: noqa: E501
from __future__ import annotations

import ast
import inspect
import itertools
import json
import random
import subprocess
import sys
import textwrap
from datetime import UTC, datetime
from hashlib import sha256

from _common import ROOT, entrypoint
from check_schoof_karatsuba_work import model as convolution_model
from check_schoof_quotient_work import charge, source_slice
from check_schoof_quotient_work import model as division_model

sys.path.insert(0, str(ROOT))
from Python.Set8.division_polynomials import (  # noqa: E402
    add,
    divide,
    gcd,
    multiply,
    negate,
    normalize,
)
from Python.Set8.number_theory import inverse  # noqa: E402
from Python.Set8.schoof import _polynomial_inverse_mod  # noqa: E402

MODULES = (
    "SchoofPolynomialArrayBounds",
    "SchoofPolynomialArithmeticWork",
    "SchoofPolynomialEuclidExecution",
    "SchoofPolynomialEuclidWork",
    "SchoofPolynomialInverseCertificate",
    "SchoofPolynomialInverseWork",
    "SchoofPolynomialInverseExecution",
    "SchoofPolynomialGcdWork",
)
SOURCES = (
    "scripts/check_schoof_euclid_work.py",
    "scripts/check_schoof_karatsuba_work.py",
    "scripts/check_schoof_quotient_work.py",
    "Python/Set8/division_polynomials.py",
    "Python/Set8/schoof.py",
    "Python/Set8/number_theory.py",
    "CSharp/Set8/Schoof.cs",
    "CSharp/Set8/NumberTheory.cs",
    "lean/SchoofInverseBridge.lean",
    "lean/SchoofDivisionWrapperWork.lean",
    "lean/EuclidInverseWork.lean",
) + tuple(f"lean/{name}.lean" for name in MODULES)


def norm_cost(p, values):
    return sum(charge(value, p) + 2 for value in values) + 1


def trim_checks(values):
    length = len(values)
    while length and values[length - 1] == 0:
        length -= 1
    return len(values) - length + 1


def inverse_cost(value, p):
    old_r, r, old_s, s, cost = value % p, p, 1, 0, 1
    while r:
        q = old_r // r
        cost += (
            charge(old_r, r)
            + charge(q, r)
            + charge(old_r, q * r)
            + charge(q, s)
            + charge(old_s, q * s)
            + r.bit_length()
            + 13
        )
        old_r, r, old_s, s = r, old_r - q * r, s, old_s - q * s
    assert old_r == 1
    return (
        charge(value, p) + cost + 2 * charge(old_s, p) + 3 * (p.bit_length() + 1) + 20
    )


def inverse_budget(bits):
    return (
        (2 * bits + 1) * (6 * (2 * bits + 1) ** 2 + 12)
        + 1
        + 3 * (2 * bits + 1) ** 2
        + 3 * (bits + 1)
        + 20
    )


def budgets(bits, limit):
    def unit(width):
        return 2 * (2 * width + 1) ** 2 + 6

    width = 5 * limit.bit_length() + 2 * bits + 4
    mul = (
        64 * (limit + 1) ** 2 * unit(width)
        + 2 * limit * ((width + bits + 1) ** 2 + 2)
        + 1
    )
    neg = limit * ((bits + 2) ** 2 + (2 * bits + 1) ** 2 + 5) + 2
    add_work = limit * ((2 * bits + 1) ** 2 + (2 * bits + 2) ** 2 + 6) + 2
    update = (2 * bits + 1) ** 2 + 2 * (3 * bits + 1) ** 2 + 7
    factor = (2 * bits + 1) ** 2 + (3 * bits + 1) ** 2 + 4
    division = (
        limit * (factor + (limit + 1) * update + 8)
        + limit * (2 * ((2 * bits + 1) ** 2 + 2) + 4)
        + inverse_budget(bits)
        + 9
    )
    comparison = 2 * limit * (2 * (bits + 1) ** 2 + 1) + 1
    return mul, neg, add_work, division, comparison


def strings(values):
    return list(map(str, values))


class Recorder:
    def __init__(self, p, modulus, value, division_only, production, skip):
        self.p, self.limit = p, max(len(value), len(modulus) + 1)
        self.division_only, self.production, self.skip = division_only, production, skip
        self.events, self.states, self.cost = [], [], 1
        self.terminal = False

    def state(self, old_r, right, old_c=(), coefficient=(), terminal=False):
        assert all(
            0 <= x < self.p
            for values in (old_r, right, old_c, coefficient)
            for x in values
        )
        assert all(
            len(values) <= self.limit for values in (old_r, right, old_c, coefficient)
        )
        if not self.division_only:
            assert (
                len(old_c) + len(right) <= self.limit
                and len(coefficient) + len(old_r) <= self.limit
            )
        if self.states:
            assert len(right) < len(self.states[-1][1])
        self.states.append([list(old_r), list(right), list(old_c), list(coefficient)])
        self.events.append(
            dict(
                kind="State",
                a=strings(old_r),
                b=strings(right),
                c=strings(old_c),
                d=strings(coefficient),
            )
        )
        self.terminal = terminal
        if not terminal:
            self.cost += 2 if self.division_only else 8

    def record(self, kind, a, b, output, remainder=()):
        cap = 2 * self.limit + 1 if self.terminal else self.limit
        assert all(len(values) <= cap for values in (a, b, output, remainder))
        assert all(
            0 <= x < self.p for values in (a, b, output, remainder) for x in values
        )
        self.events.append(
            dict(
                kind=kind,
                a=strings(a),
                b=strings(b),
                c=strings(output),
                d=strings(remainder),
            )
        )

    def div(self, left, right, p=None):
        output, stats = division_model(self.p, right, left, True)
        answer = tuple(tuple(map(int, values)) for values in output)
        if self.production:
            assert divide(left, right, self.p) == answer
        q, r = answer
        prepared = normalize(left, self.p)
        allocated = max(0, len(prepared) - len(right) + 1)
        raw_q = (*q, *(0 for _ in range(allocated - len(q))))
        mapped = tuple(x % self.p for x in left)
        self.cost += (
            norm_cost(self.p, left)
            + trim_checks(mapped)
            + allocated
            + stats.cost
            + norm_cost(self.p, raw_q)
            + trim_checks(raw_q)
            + inverse_cost(right[-1], self.p)
            + 4
        )
        self.record("Div", left, right, q, r)
        return answer

    def mul(self, left, right, p=None):
        raw, work, _, _ = convolution_model(self.skip, left, right)
        cap = 2 * self.limit + 1 if self.terminal else self.limit
        assert len(raw) <= cap
        width = 5 * cap.bit_length() + 2 * self.p.bit_length() + 4
        assert all(abs(value).bit_length() <= width for value in raw)
        answer = normalize(raw, self.p)
        if self.production:
            assert multiply(left, right, self.p) == answer
        self.cost += work + norm_cost(self.p, raw)
        self.record("Mul", left, right, answer)
        return answer

    def neg(self, values, p=None):
        answer = normalize(tuple(-x for x in values), self.p)
        if self.production:
            assert negate(values, self.p) == answer
        self.cost += (
            sum(charge(-1, x) + charge(-x, self.p) + 4 for x in values)
            + trim_checks(tuple(-x % self.p for x in values))
            + 1
        )
        self.record("Neg", values, (), answer)
        return answer

    def add(self, left, right, p=None):
        raw = tuple(
            (left[i] if i < len(left) else 0) + (right[i] if i < len(right) else 0)
            for i in range(max(len(left), len(right)))
        )
        answer = normalize(raw, self.p)
        if self.production:
            assert add(left, right, self.p) == answer
        self.cost += (
            sum(
                charge(
                    left[i] if i < len(left) else 0, right[i] if i < len(right) else 0
                )
                + charge(x, self.p)
                + 5
                for i, x in enumerate(raw)
            )
            + trim_checks(tuple(x % self.p for x in raw))
            + 1
        )
        self.record("Add", left, right, answer)
        return answer

    def inverse(self, value, p=None):
        answer = pow(value, -1, self.p)
        if self.production:
            assert inverse(value, self.p) == answer
        self.cost += inverse_cost(value, self.p)
        self.record("Inverse", (value,), (), (answer,))
        return answer

    def not_equal(self, left, right):
        self.cost += (
            2 * (sum(charge(x, 0) for x in left) + sum(charge(0, y) for y in right))
            + len(left)
            + len(right)
            + 1
        )
        answer = tuple(left) != tuple(right)
        self.record("Equal", left, right, (int(not answer),))
        return answer

    def done(self, accepted):
        self.cost += (
            (6 if self.states[-1][0] else 3)
            if self.division_only
            else (13 if accepted else 1)
        )
        bits = self.p.bit_length()
        mul, neg, add_work, div, _ = budgets(bits, self.limit)
        if self.division_only:
            bound = len(self.states[0][1]) * (div + 2) + inverse_budget(bits) + mul + 8
        else:
            wide_mul, _, wide_add, wide_div, compare = budgets(bits, 2 * self.limit + 1)
            finish = (
                inverse_budget(bits)
                + 3 * wide_mul
                + 2 * wide_div
                + wide_add
                + 2 * compare
                + 10
            )
            bound = (
                len(self.states[0][1]) * (div + mul + neg + add_work + 8) + finish + 4
            )
        assert self.cost <= bound


class Instrument(ast.NodeTransformer):
    def __init__(self, gcd_route):
        self.gcd_route = gcd_route
        self.loops = self.comparisons = 0

    def visit_Compare(self, node):
        self.generic_visit(node)
        if isinstance(node.ops[0], ast.NotEq) and not (
            isinstance(node.left, ast.Call)
            and isinstance(node.left.func, ast.Name)
            and node.left.func.id == "len"
        ):
            self.comparisons += 1
            return ast.Call(
                ast.Attribute(
                    ast.Name("_tracker", ast.Load()), "not_equal", ast.Load()
                ),
                [node.left, node.comparators[0]],
                [],
            )
        return node

    def visit_While(self, node):
        self.generic_visit(node)
        names = (
            ("left", "right")
            if self.gcd_route
            else ("old_remainder", "remainder", "old_coefficient", "coefficient")
        )

        def state(terminal):
            return ast.Expr(
                ast.Call(
                    ast.Attribute(
                        ast.Name("_tracker", ast.Load()), "state", ast.Load()
                    ),
                    [ast.Name(name, ast.Load()) for name in names],
                    [ast.keyword("terminal", ast.Constant(terminal))],
                )
            )

        node.body.insert(0, state(False))
        self.loops += 1
        return [node, state(True)]


def instrument(function, gcd_route):
    tree = ast.parse(textwrap.dedent(inspect.getsource(function)))
    transformer = Instrument(gcd_route)
    transformer.visit(tree)
    assert transformer.loops == 1 and transformer.comparisons == (0 if gcd_route else 2)
    namespace = dict(function.__globals__)
    exec(
        compile(ast.fix_missing_locations(tree), "<source polynomial Euclid>", "exec"),
        namespace,
    )
    return namespace[function.__name__], namespace


def reference(recorder, modulus, value):
    old_r, right, old_c, coefficient = modulus, value, (), (1,)
    while right:
        recorder.state(
            old_r,
            right,
            () if recorder.division_only else old_c,
            () if recorder.division_only else coefficient,
        )
        q, next_r = recorder.div(old_r, right)
        old_r, right = right, next_r
        if not recorder.division_only:
            old_c, coefficient = (
                coefficient,
                recorder.add(old_c, recorder.neg(recorder.mul(q, coefficient))),
            )
    recorder.state(
        old_r,
        right,
        () if recorder.division_only else old_c,
        () if recorder.division_only else coefficient,
        terminal=True,
    )
    if recorder.division_only:
        return recorder.mul(old_r, (recorder.inverse(old_r[-1]),)) if old_r else ()
    if len(old_r) != 1:
        return None
    scaled = recorder.mul(old_c, (recorder.inverse(old_r[0]),))
    answer = recorder.div(scaled, modulus)[1]
    product = recorder.mul(value, answer)
    q, rest = recorder.div(product, modulus)
    assert not recorder.not_equal(rest, (1,))
    assert not recorder.not_equal(recorder.add(recorder.mul(q, modulus), rest), product)
    return answer


CS_WRAPPERS = r"""
    private void ObserveState(BigInteger[] a,BigInteger[] b,BigInteger[]? c=null,BigInteger[]? d=null)=>Trace.Current.Put("State",a,b,c??[],d??[]);
    private BigInteger[] ObservedMul(BigInteger[] a,BigInteger[] b){var r=Mul(a,b);Trace.Current.Put("Mul",a,b,r,[]);return r;}
    private BigInteger[] ObservedNeg(BigInteger[] a){var r=Neg(a);Trace.Current.Put("Neg",a,[],r,[]);return r;}
    private BigInteger[] ObservedAdd(BigInteger[] a,BigInteger[] b){var r=Add(a,b);Trace.Current.Put("Add",a,b,r,[]);return r;}
    private (BigInteger[] Quotient,BigInteger[] Remainder) ObservedDiv(BigInteger[] a,BigInteger[] b){var r=Div(a,b);Trace.Current.Put("Div",a,b,r.Quotient,r.Remainder);return r;}
    private BigInteger ObservedInverse(BigInteger a,BigInteger p){var r=NumberTheory.Inverse(a,p);Trace.Current.Put("Inverse",[a],[],[r],[]);return r;}
    private static bool ObservedNotEqual(BigInteger[] a,BigInteger[] b){bool same=a.SequenceEqual(b);Trace.Current.Put("Equal",a,b,[same?1:0],[]);return !same;}
"""
CS_TRACE = r"""
internal sealed class Trace{
    internal static Trace Current=null!;
    internal readonly List<object> Events=[];
    internal void Put(string kind,BigInteger[] a,BigInteger[] b,BigInteger[] c,BigInteger[] d)=>Events.Add(new{kind,a=a.Select(x=>x.ToString()).ToArray(),b=b.Select(x=>x.ToString()).ToArray(),c=c.Select(x=>x.ToString()).ToArray(),d=d.Select(x=>x.ToString()).ToArray()});
}
"""
CS_PROGRAM = r"""using System.Numerics;
using System.Text.Json;
using JsonDocument data=JsonDocument.Parse(File.ReadAllText(args[0]));
List<object> results=[];
foreach(JsonElement row in data.RootElement.EnumerateArray()){
 BigInteger p=BigInteger.Parse(row[0].GetString()!);
 BigInteger[] m=row[1].EnumerateArray().Select(x=>BigInteger.Parse(x.GetString()!)).ToArray();
 BigInteger[] v=row[2].EnumerateArray().Select(x=>BigInteger.Parse(x.GetString()!)).ToArray();
 var field=new PolynomialField(p);var g=field.Gcd(m,v);Trace.Current=new();var observedG=field.ObservedGcd(m,v);
 if(!g.SequenceEqual(observedG))throw new Exception("Changed gcd");var gcdEvents=Trace.Current.Events;
 BigInteger[]? original=null,observed=null;
 try{original=field.InverseMod(v,m);}catch(DivideByZeroException){}
 Trace.Current=new();try{observed=field.ObservedInverseMod(v,m);}catch(DivideByZeroException){}
 if((original is null)!=(observed is null)||(original is not null && !original.SequenceEqual(observed!)))throw new Exception("Changed inverse");
 results.Add(new{gcd=g.Select(x=>x.ToString()).ToArray(),gcdEvents,inverse=original?.Select(x=>x.ToString()).ToArray(),inverseEvents=Trace.Current.Events});
}
File.WriteAllText(args[1],JsonSerializer.Serialize(results));
"""


def write_harness(work):
    source = (ROOT / "CSharp/Set8/Schoof.cs").read_text(encoding="utf8")
    field = source_slice(
        source,
        "internal sealed class PolynomialField(BigInteger prime)",
        "    internal BigInteger[] PowerMod(",
    )
    gcd_source = source_slice(
        source,
        "    internal BigInteger[] Gcd(",
        "    internal BigInteger[] InverseMod(",
    )
    inv_source = source_slice(
        source,
        "    internal BigInteger[] InverseMod(",
        "    internal BigInteger[] PowerMod(",
    )
    observed_gcd = (
        gcd_source.replace(" Gcd(", " ObservedGcd(", 1)
        .replace("Div(", "ObservedDiv(")
        .replace("Mul(", "ObservedMul(")
        .replace("NumberTheory.Inverse(", "ObservedInverse(")
    )
    old = "        while (right.Length > 0) (left, right) = (right, ObservedDiv(left, right).Remainder);"
    assert observed_gcd.count(old) == 1
    observed_gcd = observed_gcd.replace(
        old,
        "        while(right.Length>0){ObserveState(left,right);(left,right)=(right,ObservedDiv(left,right).Remainder);}\n        ObserveState(left,right);",
    )
    observed_inv = inv_source.replace(" InverseMod(", " ObservedInverseMod(", 1)
    for name in ("Div", "Mul", "Add", "Neg"):
        observed_inv = observed_inv.replace(name + "(", "Observed" + name + "(")
    observed_inv = observed_inv.replace("NumberTheory.Inverse(", "ObservedInverse(")
    old = "        while (remainder.Length > 0)\n        {"
    assert observed_inv.count(old) == 1
    observed_inv = observed_inv.replace(
        old,
        old
        + "\n            ObserveState(oldRemainder,remainder,oldCoefficient,coefficient);",
    )
    observed_inv = observed_inv.replace(
        "        if (oldRemainder.Length != 1)",
        "        ObserveState(oldRemainder,remainder,oldCoefficient,coefficient);\n        if (oldRemainder.Length != 1)",
    )
    observed_inv = observed_inv.replace(
        "!rest.SequenceEqual(new BigInteger[] { 1 })",
        "ObservedNotEqual(rest,new BigInteger[] { 1 })",
    )
    old = "!ObservedAdd(ObservedMul(certificateQuotient, modulus), rest).SequenceEqual(product)"
    assert observed_inv.count(old) == 1
    observed_inv = observed_inv.replace(
        old,
        "ObservedNotEqual(ObservedAdd(ObservedMul(certificateQuotient,modulus),rest),product)",
    )
    number = (ROOT / "CSharp/Set8/NumberTheory.cs").read_text(encoding="utf8")
    scalar = source_slice(
        number,
        "    public static BigInteger Mod(",
        "    public static BigInteger GcdManual(",
    )
    code = (
        "using System.Numerics;\n"
        + field
        + observed_gcd
        + observed_inv
        + CS_WRAPPERS
        + "}\ninternal static class NumberTheory{\n"
        + scalar
        + "}\n"
        + CS_TRACE
    )
    (work / "Native.cs").write_text(code, encoding="utf8")
    (work / "Program.cs").write_text(CS_PROGRAM, encoding="utf8")
    project = work / "EuclidWork.csproj"
    project.write_text(
        '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net10.0</TargetFramework><ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable><UseSharedCompilation>false</UseSharedCompilation><TreatWarningsAsErrors>true</TreatWarningsAsErrors><NuGetAudit>false</NuGetAudit></PropertyGroup></Project>',
        encoding="utf8",
    )
    config = work / "NuGet.Config"
    config.write_text(
        "<configuration><packageSources><clear /></packageSources></configuration>",
        encoding="utf8",
    )
    return project, config, sha256((field + scalar).encode()).hexdigest()


def cases():
    for p in (2, 3):
        moduli = [
            values
            for length in (2, 3)
            for values in itertools.product(range(p), repeat=length)
            if values[-1]
        ]
        values = [()] + [
            v
            for length in (1, 2, 3)
            for v in itertools.product(range(p), repeat=length)
            if v[-1]
        ]
        for m, v in itertools.product(moduli, values):
            yield p, m, v
    rng = random.Random(0xEAC2)
    for p in (17, 257, 2**127 - 1):
        for degree in (1, 2, 7, 31, 64, 96):
            m = tuple(rng.randrange(p) for _ in range(degree)) + (rng.randrange(1, p),)
            for length in (0, 1, degree, degree + 1, degree + 4):
                v = normalize(tuple(rng.randrange(p) for _ in range(length)), p)
                yield p, m, v
            # Repeated factors force the nonunit branch without a probabilistic premise.
            factor = (rng.randrange(p), 1)
            yield p, multiply(m, factor, p), multiply(m, (1, 1), p)


def command(*args):
    result = subprocess.run(
        list(map(str, args)), cwd=ROOT, capture_output=True, text=True
    )
    if result.returncode:
        raise RuntimeError((result.stdout + result.stderr)[-5000:])


def main():
    pins = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}
    funcs = [instrument(gcd, True), instrument(_polynomial_inverse_mod, False)]
    matrix, expected = [], []
    accepted = rejected = states = rows = 0
    python_cost = csharp_cost = 0
    for p, m, v in cases():
        matrix.append([str(p), strings(m), strings(v)])
        row = {}
        for route, (function, namespace) in enumerate(funcs):
            plain = route == 0
            model = Recorder(p, m, v, plain, False, False)
            reference_result = reference(model, m, v)
            model.done(reference_result is not None)
            observed = Recorder(p, m, v, plain, True, True)
            namespace.update(
                _tracker=observed,
                divide=observed.div,
                multiply=observed.mul,
                negate=observed.neg,
                add=observed.add,
                inverse=observed.inverse,
            )
            try:
                actual = function(m, v, p) if plain else function(v, m, p)
            except ZeroDivisionError:
                assert not plain
                actual = None
            observed.done(actual is not None)
            original = gcd(m, v, p) if plain else None
            if not plain:
                try:
                    original = _polynomial_inverse_mod(v, m, p)
                except ZeroDivisionError:
                    pass
            assert actual == original == reference_result
            assert observed.events == model.events
            python_cost += observed.cost
            csharp_cost += model.cost
            row["gcd" if plain else "inverse"] = (
                None if actual is None else strings(actual)
            )
            row["gcdEvents" if plain else "inverseEvents"] = model.events
            if not plain:
                accepted += actual is not None
                rejected += actual is None
                states += len(model.states)
                rows += len(model.states) - 1
        expected.append(row)
    work = ROOT / "outputs/research/mathematics/schoof-euclid-host"
    work.mkdir(parents=True, exist_ok=True)
    project, config, native_hash = write_harness(work)
    inputs, outputs = work / "input.json", work / "output.json"
    encoded = json.dumps(matrix)
    inputs.write_text(encoded, encoding="utf8")
    command(
        "dotnet", "restore", project, "--configfile", config, "--verbosity", "quiet"
    )
    command(
        "dotnet",
        "run",
        "--project",
        project,
        "--no-restore",
        "--no-launch-profile",
        "--verbosity",
        "quiet",
        "--",
        inputs,
        outputs,
    )
    assert json.loads(outputs.read_text()) == expected
    assert all(
        sha256((ROOT / name).read_bytes()).hexdigest() == digest
        for name, digest in pins.items()
    )
    receipt = dict(
        recordedAtUtc=datetime.now(UTC).isoformat(),
        passed=True,
        sourceSha256=pins,
        inputSha256=sha256(encoded.encode()).hexdigest(),
        nativeMethodsSourceSha256=native_hash,
        cases=len(matrix),
        unitAccepted=accepted,
        nonunitRejected=rejected,
        extendedStates=states,
        extendedRows=rows,
        pythonProjectedCost=str(python_cost),
        csharpProjectedCost=str(csharp_cost),
        largestModulusDegree=max(len(row[1]) - 1 for row in matrix),
        scope="Pure polynomial arithmetic. Unchanged original Python/C# gcd and inverse methods, source-instrumented copies and independent loop models agree on every primitive call, all four reached state arrays, terminal discarded coefficients, final guards, returned arrays and nonunit rejection. Exact primitive costs compose the separately checked division/Karatsuba/manual inverse models and obey the new whole-loop/whole-wrapper budgets under both native leaf policies. Every canonical state and sharp opposite-remainder length potential is checked. Finite checks supplement the universal Lean proofs. No protocol, distribution, compiler, allocator or wall-time claim.",
    )
    (ROOT / "docs/benchmarks/schoof-euclid-work-checks.json").write_text(
        json.dumps(receipt, indent=2) + "\n", encoding="utf8"
    )
    print(
        f"PASS {len(matrix)} cases; {accepted} unit successes; {rejected} nonunit rejections; {states} complete extended states"
    )


if __name__ == "__main__":
    entrypoint(main)
