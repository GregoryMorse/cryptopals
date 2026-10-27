"""Check literal pre-Newton eta generation and original-input arithmetic bounds.

An independent logarithmic-derivative recurrence supplies integer reference
coefficients; reducing those coefficients also checks composite rings. Inner
product prefixes are checked without retaining quadratic observation lists.
"""

# Preserve readable literal native statements.
# ruff: noqa: E501
from __future__ import annotations

import inspect
import json
from collections import Counter
from datetime import UTC, datetime
from functools import cache
from hashlib import sha256
from math import gcd

import check_sea_eta_seeds as seeds
import check_sea_series_arithmetic as primitives
import check_sea_series_loops as loops
from _common import ROOT, entrypoint
from check_schoof_integer_work import charge, method
from check_schoof_newton_cache_work import command

from Python.Set8 import eta_modular

MODULES = (
    "SEAEtaParameterBounds",
    "SEAEtaParameterWork",
    "SEAEtaQuotientBounds",
    "SEAEtaQuotientWork",
    "SEASeriesSequentialWork",
    "SEASeriesSequentialSemantics",
    "SEAEtaQuotientSemantics",
    "SEAEtaWeightedBounds",
    "SEAEtaWeightedIndices",
    "SEAEtaWeightedWork",
    "SEAEtaPowerSumsLoop",
    "SEAEtaPowerSumsBounds",
    "SEAEtaPowerSumsWork",
    "SEAEtaPowerSumsSemantics",
)
SOURCES = tuple(
    dict.fromkeys(
        ("scripts/check_sea_eta_power_sums.py",)
        + seeds.SOURCES
        + tuple(f"lean/{m}.lean" for m in MODULES)
    )
)
replace = seeds.replace_once


def event(kind, *values):
    return dict(kind="weighted_" + kind, values=list(map(str, values)))


def harness(work):
    project, config = seeds.harness(work)
    original = (ROOT / "CSharp/Set8/EtaModular.cs").read_text(encoding="utf8")
    generator = method(original, "    internal static Relation Generate(")
    body = generator[
        generator.index("        int s = 1;") : generator.index(
            "        BigInteger[] jUnit ="
        )
    ]
    body = replace(
        body,
        "checked(s * (ell - 1)) % 12 != 0",
        "Observe.Scale(s,ell,checked(s * (ell - 1)))",
    )
    body = replace(
        body, "checked(i * v / ell)", "Observe.Weight(i,v,ell,checked(i * v / ell))"
    )
    body = replace(
        body, "checked(i * v) % ell", "Observe.Remainder(i,v,ell,checked(i * v) % ell)"
    )
    line = "int exponent = n - weights[i], source = checked(ell * n + sourceRemainder);"
    body = replace(
        body,
        line,
        line + '\n                Observe.Add("weighted_indices",i,n,exponent,source);',
    )
    line = "row[n] += ell * fPower[source];"
    body = replace(
        body,
        line,
        'Observe.Add("weighted_ordinary",i,n,ell,fPower[source],row[n],ell*fPower[source]); '
        + line
        + ' Observe.Add("weighted_ordinary_done",i,n,row[n]);',
    )
    line = "if (exponent >= i * v) row[n] += exceptional * reciprocalPower[exponent - i * v];"
    body = replace(
        body,
        line,
        'if (Observe.Branch(i,n,exponent,i*v)) { Observe.Add("weighted_exceptional",i,n,exponent-i*v,exceptional,reciprocalPower[exponent-i*v],row[n],exceptional*reciprocalPower[exponent-i*v]); row[n] += exceptional * reciprocalPower[exponent - i * v]; Observe.Add("weighted_exceptional_done",i,n,row[n]); }',
    )
    line = "row[n] = ring.Reduce(row[n]);"
    body = replace(body, line, line + ' Observe.Add("weighted_normalized",i,n,row[n]);')
    body = replace(
        body,
        "sums.Add(row);",
        "sums.Add(row); snapshots.Add(new{stage=i,first=Text(fPower),second=Text(reciprocalPower),scalar=exceptional.ToString(),row=Text(row)});",
    )
    prepared = (
        """
    internal static string[] Text(BigInteger[] values)=>values.Select(x=>x.ToString()).ToArray();
    internal static object Prepare(SeriesRing ring,int ell,int verificationTerms) {
        var snapshots=new List<object>();
"""
        + body
        + """
        return new{s,v,precision,expanded,eta=Text(eta),quotient=Text(quotient),unit=Text(unit),reciprocal=Text(reciprocal),weights,
          first=Text(fPower),second=Text(reciprocalPower),sums=sums.Select(Text).ToArray(),snapshots};
    }
"""
    )
    path = work / "Program.cs"
    source = path.read_text(encoding="utf8")
    marker = "\n}\n\nstatic class Observe {"
    source = replace(source, marker, prepared + marker)
    helpers = """
  internal static bool Scale(int s,int ell,int raw) {Add("weighted_scale",s,raw,raw%12);return raw%12!=0;}
  internal static int Weight(int i,int v,int ell,int answer) {Add("weighted_weight",i,i*v,answer);return answer;}
  internal static int Remainder(int i,int v,int ell,int answer) {Add("weighted_remainder",i,i*v,answer);return answer;}
  internal static bool Branch(int i,int n,int exponent,int product) {Add("weighted_branch",i,n,exponent,product,exponent>=product?1:0);return exponent>=product;}
"""
    source = replace(
        source, "  internal static void Add(", helpers + "  internal static void Add("
    )
    line = "internal static void Add(string kind,params BigInteger[] values)=>Events.Add(new{kind,values=values.Select(x=>x.ToString()).ToArray()});"
    source = replace(
        source,
        line,
        'internal static void Add(string kind,params BigInteger[] values) {if(kind.StartsWith("weighted_")) Events.Add(new{kind,values=values.Select(x=>x.ToString()).ToArray()});}',
    )
    source = (
        source[: source.index("static class Program {")]
        + """
static class Program {
  static void Main(string[] args) {
    using var document=JsonDocument.Parse(File.ReadAllText(args[0]));
    var replies=new List<object>();
    foreach(var row in document.RootElement.EnumerateArray()) {
      Observe.Events.Clear();
      BigInteger? modulus=row.GetProperty("modulus").ValueKind==JsonValueKind.Null?null:BigInteger.Parse(row.GetProperty("modulus").GetString()!);
      var data=NativeSeries.Prepare(new NativeSeries.SeriesRing(modulus),row.GetProperty("ell").GetInt32(),row.GetProperty("verification").GetInt32());
      replies.Add(new{data,events=Observe.Events.ToArray()});
    }
    File.WriteAllText(args[1],JsonSerializer.Serialize(replies));
  }
}
"""
    )
    path.write_text(source, encoding="utf8", newline="\n")
    return project, config


def python_function(events):
    def observe(kind, *values):
        events.append(event(kind, *values))

    def scale_test(candidate, ell, raw):
        observe("scale", candidate, raw, raw % 12)
        return raw % 12 == 0

    def weight(i, v, ell, answer):
        observe("weight", i, i * v, answer)
        return answer

    def remainder(i, v, ell, answer):
        observe("remainder", i, i * v, answer)
        return answer

    def branch(i, n, exponent, product):
        observe("branch", i, n, exponent, product, int(exponent >= product))
        return exponent >= product

    class ObservedRing(eta_modular._SeriesRing):
        def multiply(self, left, right, precision):
            events.append(
                dict(
                    kind="call",
                    left=list(map(str, left)),
                    right=list(map(str, right)),
                    precision=precision,
                )
            )
            return super().multiply(left, right, precision)

    original = inspect.getsource(eta_modular.eta_modular_relation)
    body = original[original.index("    s = next(") : original.index("    j_unit =")]
    body = replace(
        body, "value * (ell - 1) % 12 == 0", "scale_test(value,ell,value * (ell - 1))"
    )
    body = replace(
        body,
        "[i * v // ell for i in range(ell + 2)]",
        "[observe_weight(i,v,ell,i * v // ell) for i in range(ell + 2)]",
    )
    body = replace(
        body,
        "source_remainder = (i * v) % ell",
        "source_remainder = remainder(i,v,ell,(i * v) % ell)",
    )
    line = "source = ell * n + source_remainder"
    body = replace(
        body, line, line + '\n            observe("indices",i,n,exponent,source)'
    )
    line = "row[n] += ell * f_power[source]"
    body = replace(
        body,
        line,
        'observe("ordinary",i,n,ell,f_power[source],row[n],ell*f_power[source])\n            '
        + line
        + '\n            observe("ordinary_done",i,n,row[n])',
    )
    body = replace(body, "if exponent >= i * v:", "if branch(i,n,exponent,i*v):")
    line = "row[n] += exceptional * reciprocal_power[exponent - i * v]"
    body = replace(
        body,
        line,
        'observe("exceptional",i,n,exponent-i*v,exceptional,reciprocal_power[exponent-i*v],row[n],exceptional*reciprocal_power[exponent-i*v])\n                '
        + line
        + '\n                observe("exceptional_done",i,n,row[n])',
    )
    line = "row[n] = ring.reduce(row[n])"
    body = replace(body, line, line + '\n            observe("normalized",i,n,row[n])')
    body = replace(
        body,
        "sums.append(row)",
        "sums.append(row)\n        snapshots.append(dict(stage=i,first=list(map(str,f_power)),second=list(map(str,reciprocal_power)),scalar=str(exceptional),row=list(map(str,row))))",
    )
    code = (
        "def prepare(ring,ell,verification_terms):\n    snapshots=[]\n"
        + body
        + """
    return dict(s=s,v=v,precision=precision,expanded=expanded,eta=list(map(str,eta)),quotient=list(map(str,quotient)),unit=list(map(str,unit)),reciprocal=list(map(str,reciprocal)),weights=weights,first=list(map(str,f_power)),second=list(map(str,reciprocal_power)),sums=[list(map(str,row)) for row in sums],snapshots=snapshots)
"""
    )
    namespace = dict(
        _eta_unit=eta_modular._eta_unit,
        _substitute=eta_modular._substitute,
        observe=observe,
        scale_test=scale_test,
        observe_weight=weight,
        remainder=remainder,
        branch=branch,
    )
    exec(compile(code, "<observed literal pre-Newton eta phase>", "exec"), namespace)
    return ObservedRing, namespace["prepare"]


def filled_bits(modulus, h, p):
    return (h + 1) * p + 1 if modulus is None else modulus.bit_length()


def power_height(modulus, p, h, exponent):
    result = max(h, 1, 0 if modulus is None else modulus.bit_length())
    for _ in range(exponent.bit_length()):
        result = loops.next_height(modulus, p, result)
    return result


def sequential_bits(modulus, p, h, stage):
    return (
        1 + stage * (h + p.bit_length())
        if modulus is None
        else max(1, modulus.bit_length())
    )


def scalar_bits(modulus, ell, s, stage):
    return power_height(modulus, 1, ell.bit_length(), s * stage)


def row_budget(modulus, ell, s, v, stage, p, fh, rh):
    scalar_h = scalar_bits(modulus, ell, s, stage)
    raw_h = max(ell.bit_length() + fh, scalar_h + rh) + 1
    width = raw_h + fh + rh + scalar_h + ell.bit_length() + 1
    index_h = (ell * p + stage * v + p + v + ell + stage + 1).bit_length()
    cell = (
        9 * (4 * index_h + 1) ** 2
        + 4 * (2 * width + 1) ** 2
        + loops.reduction_budget(modulus, raw_h)
        + 3 * width
        + 14
    )
    setup = (
        charge(stage, v)
        + charge(stage * v, ell)
        + charge(s, stage)
        + charge(stage, 0)
        + 7
    )
    seed = max(ell.bit_length(), 1, 0 if modulus is None else modulus.bit_length())
    allowance = (
        8
        + loops.power_budget(modulus, 1, s * stage, seed)
        + setup
        + p
        + 8
        + p * cell
        + charge(p, p)
        + 1
    )
    return allowance, raw_h, cell


class Model:
    def __init__(self, modulus, csharp):
        self.modulus, self.csharp = modulus, csharp
        self.events, self.stats = [], Counter()

    def add(self, kind, *values):
        self.events.append(event(kind, *values))

    def multiply(self, left, right, p):
        self.events.append(
            dict(
                kind="call",
                left=list(map(str, left)),
                right=list(map(str, right)),
                precision=p,
            )
        )

        def get(values, i):
            return values[i] if i < len(values) else 0

        h = (
            max((abs(x).bit_length() for x in left), default=0)
            + max((abs(x).bit_length() for x in right), default=0)
            + p.bit_length()
        )
        raw, dot_work = [], 0
        for n in range(p):
            total, work = 0, 1
            for i in range(n + 1):
                a, b = get(left, i), get(right, n - i)
                work += charge(a, 0) + charge(b, 0) + 6
                if a and b:
                    work += charge(a, b) + charge(total, a * b) + 6
                    total += a * b
                assert abs(total).bit_length() <= h
            raw.append(total)
            dot_work += work
        row_controls = 1 + sum(
            3 + (0 if a == 0 else 7 * min(len(right), p - i) + 1)
            for i, a in enumerate(left[:p])
        )
        controls = 3 * p + 2 * min(len(left), p) + row_controls + 7
        reduced = [primitives.reduce_cost(x, self.modulus, self.csharp) for x in raw]
        self.stats["multiplyCalls"] += 1
        return [x for x, _ in reduced], dot_work + controls + sum(
            w + 2 for _, w in reduced
        ) + 1 + 4

    def power(self, values, exponent, p):
        result, work = [1] + [0] * (p - 1), p + 7
        zero_exponent = exponent == 0
        while exponent:
            if exponent & 1:
                result, paid = self.multiply(result, values, p)
                work += paid
            work += loops.control(exponent) + 1
            exponent >>= 1
            if exponent:
                values, paid = self.multiply(values, values, p)
                work += paid
        self.stats["powerCalls"] += 1
        return result, work + int(zero_exponent)

    def inverse(self, values, p):
        assert values and values[0] == 1
        filled, work = [1], 1
        for n in range(1, p):
            total, dot_work = 0, 1
            for i in range(1, min(n + 1, len(values))):
                a, b = values[i], filled[n - i]
                dot_work += charge(a, b) + charge(total, a * b) + 6
                total += a * b
            value, normalization = primitives.reduce_cost(
                -total, self.modulus, self.csharp
            )
            work += (
                dot_work + abs(total).bit_length() + normalization + len(filled) + 6 + 3
            )
            filled.append(value)
        self.stats["inverseCalls"] += 1
        return filled, work + 3 + charge(values[0], 1) + 3 + p + 7

    def prepare(self, ell, verification):
        s = next(k for k in range(1, 13) if k * (ell - 1) % 12 == 0)
        for k in range(1, s + 1):
            self.add("scale", k, k * (ell - 1), k * (ell - 1) % 12)
        v, p = s * (ell - 1) // 12, s * (ell - 1) // 12 + 2 + verification
        e, modulus = ell * p, self.modulus
        eta, _, eta_work, eta_budget, _ = seeds.eta_model(e)
        sub, _, sub_work, sub_budget, _ = seeds.substitution_model(
            eta, ell, e, self.csharp
        )
        inverted, inverse_work = self.inverse(sub, e)
        quotient, quotient_work = self.multiply(eta, inverted, e)
        unit, unit_work = self.power(quotient, 2 * s, e)
        reciprocal, reciprocal_work = self.inverse(unit[:p], p)
        ih = filled_bits(modulus, 1, e)
        qh = 1 + ih + e.bit_length() if modulus is None else modulus.bit_length()
        uh = power_height(modulus, e, qh, 2 * s)
        rh = filled_bits(modulus, uh, p)
        assert all(abs(x).bit_length() <= uh for x in unit)
        assert all(abs(x).bit_length() <= rh for x in reciprocal)
        seed = max(qh, 1, 0 if modulus is None else modulus.bit_length())
        prep_work = (
            eta_work
            + sub_work
            + inverse_work
            + quotient_work
            + unit_work
            + p
            + 11
            + reciprocal_work
        )
        prep_budget = (
            eta_budget
            + sub_budget
            + seeds.inverse_budget(modulus, 1, e)
            + loops.product_budget(modulus, 1, ih, e)
            + e
            + 7
            + loops.power_budget(modulus, e, 2 * s, seed)
            + p
            + 11
            + seeds.inverse_budget(modulus, uh, p)
        )
        assert prep_work <= prep_budget
        weights = [i * v // ell for i in range(ell + 2)]
        for i, w in enumerate(weights):
            self.add("weight", i, i * v, w)
            assert w <= v < p and i * v < e
        cap = 12 * (ell + 1) + e + verification + p + 13
        parameter_h = cap.bit_length()
        parameter_unit = (2 * parameter_h + 1) ** 2
        search_work = 6 + sum(
            charge(ell, 1)
            + charge(k, ell - 1)
            + charge(k * (ell - 1), 12)
            + charge(k * (ell - 1) % 12, 0)
            + 4
            + (charge(k, 1) + 2 if k < s else 0)
            if self.csharp
            else charge(ell, 1)
            + charge(k, ell - 1)
            + charge(k * (ell - 1), 12)
            + charge(k * (ell - 1) % 12, 0)
            + 8
            for k in range(1, s + 1)
        )
        selected_work = (
            sum(
                charge(a, b)
                for a, b in [
                    (ell, 1),
                    (s, ell - 1),
                    (s * (ell - 1), 12),
                    (v, 2),
                    (v + 2, verification),
                    (ell, p),
                ]
            )
            + 7
        )
        weights_work = (
            ell
            + 7
            + sum(
                charge(i, v)
                + charge(i * v, ell)
                + charge(i, 1)
                + charge(i, ell + 2)
                + i.bit_length()
                + 6
                for i in range(ell + 2)
            )
            + charge(ell + 2, ell + 2)
            + 1
        )
        parameter_budget = (
            6
            + 12 * (5 * parameter_unit + 8)
            + 6 * parameter_unit
            + 7
            + ell
            + 7
            + (ell + 2) * (4 * parameter_unit + parameter_h + 6)
            + parameter_unit
            + 1
        )
        assert search_work + selected_work + weights_work <= parameter_budget
        first, second = [1] + [0] * (e - 1), [1] + [0] * (p - 1)
        sums, snapshots, loop_work = [[ell + 1] + [0] * (p - 1)], [], e + 2 * p + 12
        loop_budget = e + 4 + p + 4 + p + 4
        for i in range(1, ell + 2):
            old_fh, old_rh = (
                sequential_bits(modulus, e, uh, i - 1),
                sequential_bits(modulus, p, rh, i - 1),
            )
            first, fw = self.multiply(first, unit, e)
            second, rw = self.multiply(second, reciprocal, p)
            fh, sh = (
                sequential_bits(modulus, e, uh, i),
                sequential_bits(modulus, p, rh, i),
            )
            assert all(abs(x).bit_length() <= fh for x in first)
            assert all(abs(x).bit_length() <= sh for x in second)
            self.add("remainder", i, i * v, i * v % ell)
            scalar_values, scalar_work = self.power([ell], s * i, 1)
            exceptional, row = scalar_values[0], []
            allowance, raw_h, cell_allowance = row_budget(
                modulus, ell, s, v, i, p, fh, sh
            )
            row_work = (
                scalar_work
                + charge(i, v)
                + charge(i * v, ell)
                + charge(s, i)
                + charge(i, 0)
                + 7
                + p
                + 8
                + charge(p, p)
                + 1
            )
            for n in range(p):
                exponent, source = n - weights[i], ell * n + i * v % ell
                self.add("indices", i, n, exponent, source)
                assert 0 <= source < e
                a = ell * first[source]
                self.add("ordinary", i, n, ell, first[source], 0, a)
                self.add("ordinary_done", i, n, a)
                present = exponent >= i * v
                self.add("branch", i, n, exponent, i * v, int(present))
                paid = (
                    sum(
                        charge(x, y)
                        for x, y in [
                            (n, weights[i]),
                            (ell, n),
                            (ell * n, i * v % ell),
                            (i, v),
                            (exponent, i * v),
                            (n, 1),
                            (n, p),
                        ]
                    )
                    + charge(ell, first[source])
                    + charge(0, a)
                    + abs(first[source]).bit_length()
                    + 12
                )
                raw = a
                if present:
                    index = exponent - i * v
                    assert 0 <= index < p
                    b = exceptional * second[index]
                    assert abs(b).bit_length() <= raw_h
                    self.stats["maximumRawBits"] = max(
                        self.stats["maximumRawBits"], abs(b).bit_length()
                    )
                    self.add(
                        "exceptional", i, n, index, exceptional, second[index], a, b
                    )
                    raw += b
                    self.add("exceptional_done", i, n, raw)
                    paid += (
                        charge(i, v)
                        + charge(exponent, i * v)
                        + charge(exceptional, second[index])
                        + charge(a, b)
                        + 2
                        + abs(second[index]).bit_length()
                        + abs(exceptional).bit_length()
                    )
                    self.stats["exceptionalCells"] += 1
                answer, normalization = primitives.reduce_cost(
                    raw, modulus, self.csharp
                )
                paid += normalization
                assert abs(a).bit_length() <= raw_h and abs(raw).bit_length() <= raw_h
                assert paid <= cell_allowance
                self.stats["maximumRawBits"] = max(
                    self.stats["maximumRawBits"],
                    abs(a).bit_length(),
                    abs(raw).bit_length(),
                )
                self.stats["negativeExponents"] += exponent < 0
                self.stats["ordinaryCells"] += 1
                self.add("normalized", i, n, answer)
                row.append(answer)
                row_work += paid
            assert row_work <= allowance
            outer = charge(i, ell + 1) + charge(i, 1) + charge(ell, 1) + 6
            loop_work += fw + rw + row_work + outer + 6
            loop_budget += (
                loops.product_budget(modulus, old_fh, uh, e)
                + 3
                + loops.product_budget(modulus, old_rh, rh, p)
                + 3
                + allowance
                + outer
            )
            self.stats["maximumScalarBits"] = max(
                self.stats["maximumScalarBits"], abs(exceptional).bit_length()
            )
            sums.append(row)
            snapshots.append(
                dict(
                    stage=i,
                    first=list(map(str, first)),
                    second=list(map(str, second)),
                    scalar=str(exceptional),
                    row=list(map(str, row)),
                )
            )
        assert loop_work <= loop_budget
        final = 4 * charge(ell, 1) + charge(ell, 2) + charge(ell + 2, ell + 1) + 8
        work = (
            search_work
            + selected_work
            + weights_work
            + prep_work
            + loop_work
            + final
            + 12
        )
        budget = parameter_budget + prep_budget + loop_budget + final + 12
        assert work <= budget
        self.stats.update(
            generatedWork=work,
            budgetAllowance=budget,
            stages=ell + 1,
            scaleGuards=s,
            boundaryCalls=1,
        )
        return dict(
            s=s,
            v=v,
            precision=p,
            expanded=e,
            eta=list(map(str, eta)),
            quotient=list(map(str, quotient)),
            unit=list(map(str, unit)),
            reciprocal=list(map(str, reciprocal)),
            weights=weights,
            first=list(map(str, first)),
            second=list(map(str, second)),
            sums=[list(map(str, row)) for row in sums],
            snapshots=snapshots,
        )


@cache
def sigma(n):
    return sum(d for d in range(1, n + 1) if n % d == 0)


@cache
def reference_power(ell, exponent, p):
    # q F'/F = -exponent * sum_j (sigma(j)-ell*sigma(j/ell)) q^j.
    logarithmic = [0] + [
        exponent * (sigma(j) - (ell * sigma(j // ell) if j % ell == 0 else 0))
        for j in range(1, p)
    ]
    result = [1]
    for k in range(1, p):
        numerator = -sum(logarithmic[j] * result[k - j] for j in range(1, k + 1))
        value, remainder = divmod(numerator, k)
        assert remainder == 0
        result.append(value)
    return tuple(result)


def reference(ell, verification, modulus):
    s = 12 // gcd(12, ell - 1)
    v, p = s * (ell - 1) // 12, s * (ell - 1) // 12 + 2 + verification

    def reduce(x):
        return x if modulus is None else x % modulus

    def vector(xs):
        return list(map(str, map(reduce, xs)))

    snapshots, sums = [], [list(map(str, [ell + 1] + [0] * (p - 1)))]
    for i in range(1, ell + 2):
        first = reference_power(ell, 2 * s * i, ell * p)
        second = reference_power(ell, -2 * s * i, p)
        scalar = 1
        for _ in range(s * i):
            scalar *= ell
        w = i * v // ell
        row = [
            reduce(
                ell * first[ell * n + i * v % ell]
                + (scalar * second[n - w - i * v] if w + i * v <= n else 0)
            )
            for n in range(p)
        ]
        snapshots.append(
            dict(
                stage=i,
                first=vector(first),
                second=vector(second),
                scalar=str(reduce(scalar)),
                row=list(map(str, row)),
            )
        )
        sums.append(list(map(str, row)))
    return dict(
        s=s,
        v=v,
        precision=p,
        expanded=ell * p,
        eta=list(map(str, seeds.euler_reference(ell * p))),
        quotient=vector(reference_power(ell, 1, ell * p)),
        unit=vector(reference_power(ell, 2 * s, ell * p)),
        reciprocal=vector(reference_power(ell, -2 * s, p)),
        weights=[i * v // ell for i in range(ell + 2)],
        first=snapshots[-1]["first"],
        second=snapshots[-1]["second"],
        sums=sums,
        snapshots=snapshots,
    )


def cases():
    rows = [
        dict(
            ell=ell,
            verification=v,
            modulus=None if m is None else str(m),
            componentOnly=False,
        )
        for ell in (3, 5, 7, 11, 13)
        for v in (0, 2)
        for m in (None, 101, 1009**2)
    ]
    rows += [
        dict(
            ell=ell,
            verification=0,
            modulus=None if m is None else str(m),
            componentOnly=False,
        )
        for ell in (17, 19)
        for m in (None, 2**127 - 1)
    ]
    rows += [dict(ell=23, verification=0, modulus=None, componentOnly=False)]
    rows += [
        dict(
            ell=3,
            verification=16,
            modulus=None if m is None else str(m),
            componentOnly=m == 4,
        )
        for m in (None, 4, 1009**2)
    ]
    return rows


def main():
    pins = {n: sha256((ROOT / n).read_bytes()).hexdigest() for n in SOURCES}
    work = ROOT / "outputs/research/sea-eta-power-sums"
    work.mkdir(parents=True, exist_ok=True)
    project, config = harness(work)
    inputs, outputs = work / "cases.json", work / "replies.json"
    rows = cases()
    inputs.write_text(json.dumps(rows), encoding="utf8")
    command(
        "dotnet", "restore", project, "--configfile", config, "--verbosity", "quiet"
    )
    command("dotnet", "build", project, "--no-restore", "--verbosity", "quiet")
    command("dotnet", work / "bin/Debug/net10.0/SeriesMath.dll", inputs, outputs)
    native = json.loads(outputs.read_text(encoding="utf8"))
    events = []
    cls, prepare = python_function(events)
    totals, replay = {h: Counter() for h in ("python", "csharp")}, sha256()
    for row, cs in zip(rows, native, strict=True):
        ell, verification = row["ell"], row["verification"]
        modulus = None if row["modulus"] is None else int(row["modulus"])
        events.clear()
        py = dict(data=prepare(cls(modulus), ell, verification), events=events.copy())
        expected = reference(ell, verification, modulus)
        assert py["data"] == cs["data"] == expected, (row, "independent coefficients")
        for host, observed in (("python", py), ("csharp", cs)):
            model = Model(modulus, host == "csharp")
            data = model.prepare(ell, verification)
            assert observed == dict(data=data, events=model.events), (
                row,
                host,
                "ordered calls and raw row states",
            )
            stats = model.stats
            for key in tuple(stats):
                if key.startswith("maximum"):
                    totals[host][key] = max(totals[host][key], stats.pop(key))
            totals[host].update(stats)
        replay.update(
            json.dumps([row, py, cs], sort_keys=True, separators=(",", ":")).encode()
        )
    assert pins == {n: sha256((ROOT / n).read_bytes()).hexdigest() for n in SOURCES}
    report = dict(
        recordedAtUtc=datetime.now(UTC).isoformat(),
        passed=True,
        pureMathematicsOnly=True,
        callsPerHost=len(rows),
        componentOnlyCalls=sum(r["componentOnly"] for r in rows),
        totals=totals,
        sourceSha256=pins,
        replaySha256=replay.hexdigest(),
        scope="Literal selected parameters, Euler quotient/unit/reciprocal, retained sequential powers, exceptional precision-one powers and all weighted rows before Newton. Ordered component-call inputs, guards, indices, raw additions and canonical cells match generated complete arithmetic reports with original-input allowances. Independent logarithmic-derivative integer coefficients, then modular reduction, check every retained component and stage. One small-composite stress call exercises this arithmetic component despite being rejected by the outer denominator prelude. Other calls satisfy that prelude. Source argument/primality/denominator validation, Newton/extraction and whole-generator/controller costs remain separate. No protocol, cryptographic distribution, compiler/ABI or probabilistic claim.",
    )
    path = ROOT / "docs/benchmarks/sea-eta-power-sum-checks.json"
    old = json.loads(path.read_text(encoding="utf8")) if path.exists() else {}
    if {k: v for k, v in old.items() if k != "recordedAtUtc"} != {
        k: v for k, v in report.items() if k != "recordedAtUtc"
    }:
        path.write_text(
            json.dumps(report, indent=2) + "\n", encoding="utf8", newline="\n"
        )
    print(f"PASS {len(rows)} complete pre-Newton calls per host; {totals}")


if __name__ == "__main__":
    entrypoint(main)
