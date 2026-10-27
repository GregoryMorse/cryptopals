"""Literal coefficient division and eager denominator-validation arithmetic.

The source loops are observed, including their different Euclidean starts.
Standard-library gcd/inverse calls are independent references only.
"""

# Keep literal native statements and observation replacements readable.
# ruff: noqa: E501
from __future__ import annotations

import inspect
import json
from collections import Counter
from datetime import UTC, datetime
from hashlib import sha256
from math import gcd

import check_sea_series_arithmetic as primitives
from _common import ROOT, entrypoint
from check_schoof_integer_work import charge, method
from check_schoof_newton_cache_work import command

MODULES = (
    "SEASeriesExactDivision",
    "SEASeriesEuclidStart",
    "SEASeriesModularDivision",
    "SEASeriesModularWork",
    "SEASeriesDivisionWork",
    "SEASeriesDenominatorValidation",
    "SEASeriesContextValidation",
)
SOURCES = tuple(
    dict.fromkeys(
        ("scripts/check_sea_series_division.py",)
        + primitives.SOURCES
        + tuple(f"lean/{m}.lean" for m in MODULES)
    )
)


def harness(work):
    project, config = primitives.harness(work)
    path = work / "Program.cs"
    source = path.read_text(encoding="utf8")
    divide = method(source, "        internal BigInteger Divide(")
    observed = divide
    for needle, replacement in (
        (
            "                    BigInteger q = oldR / r;",
            '                    BigInteger q = oldR / r; Observe.Add("euclid",oldR,r,oldS,s,q);',
        ),
        (
            "                if (oldR != 1)",
            '                Observe.Add("terminal",oldR,r,oldS,s);\n                if (oldR != 1)',
        ),
        (
            "                return Mod(value * oldS, m);",
            '                Observe.Add("factor",value,oldS,value*oldS); return Mod(value * oldS, m);',
        ),
        (
            "            if (!remainder.IsZero)",
            '            Observe.Add("integer",value,divisor,quotient,remainder);\n            if (!remainder.IsZero)',
        ),
    ):
        assert observed.count(needle) == 1
        observed = observed.replace(needle, replacement)
    source = source.replace(divide, observed)
    source = (
        source[: source.index("static class Program {")]
        + """
static class Program {
  static void Main(string[] args) {
    using var document=JsonDocument.Parse(File.ReadAllText(args[0]));
    var replies=new List<object>();
    foreach(var row in document.RootElement.EnumerateArray()) {
      Observe.Events.Clear();
      try {
        BigInteger? modulus=row.GetProperty("modulus").ValueKind==JsonValueKind.Null?null:BigInteger.Parse(row.GetProperty("modulus").GetString()!);
        if (modulus is { } m && m < 2) throw new ArgumentOutOfRangeException(nameof(modulus));
        var ring=new NativeSeries.SeriesRing(modulus);
        BigInteger[] answer;
        if(row.GetProperty("op").GetString()=="divide")
          answer=[ring.Divide(BigInteger.Parse(row.GetProperty("value").GetString()!),row.GetProperty("divisor").GetInt32())];
        else {
          int count=row.GetProperty("count").GetInt32();
          for(int divisor=1;divisor<=count;++divisor) { Observe.Add("check",divisor); ring.Divide(0,divisor); }
          answer=[];
        }
        replies.Add(new{status="ok",values=answer.Select(x=>x.ToString()).ToArray(),events=Observe.Events.ToArray()});
      } catch(Exception ex) when(ex is ArgumentException or ArithmeticException) {
        replies.Add(new{status="rejected",values=Array.Empty<string>(),events=Observe.Events.ToArray()});
      }
    }
    File.WriteAllText(args[1],JsonSerializer.Serialize(replies));
  }
}
"""
    )
    host = (ROOT / "CSharp/Set8/EtaModular.cs").read_text(encoding="utf8")
    assert (
        "if (modulus is { } m && m < 2) throw new ArgumentOutOfRangeException(nameof(modulus));"
        in host
    )
    assert (
        "for (int divisor = 1; divisor <= ell + 1; ++divisor) ring.Divide(0, divisor);"
        in host
    )
    path.write_text(source, encoding="utf8", newline="\n")
    return project, config


def python_class():
    events = []

    def observe(kind, *values):
        events.append(dict(kind=kind, values=list(map(str, values))))

    def observed_product(value, factor, modulus):
        observe("factor", value, factor, value * factor)
        return value * factor

    def observed_divmod(value, divisor):
        quotient, remainder = divmod(value, divisor)
        observe("integer", value, divisor, quotient, remainder)
        return quotient, remainder

    inverse = inspect.getsource(primitives.inverse)
    for needle, replacement in (
        (
            "    value %= modulus",
            '    observe("entry",value,modulus)\n    value %= modulus',
        ),
        (
            "        quotient = old_r // r",
            '        quotient = old_r // r\n        observe("euclid",old_r,r,old_s,s,quotient)',
        ),
        (
            "    if old_r != 1:",
            '    observe("terminal",old_r,r,old_s,s)\n    if old_r != 1:',
        ),
    ):
        assert inverse.count(needle) == 1
        inverse = inverse.replace(needle, replacement)
    source = inspect.getsource(primitives._SeriesRing)
    for needle, replacement in (
        (
            "value * inverse(divisor, self.modulus)",
            "observed_product(value, inverse(divisor, self.modulus), self.modulus)",
        ),
        ("divmod(value, divisor)", "observed_divmod(value, divisor)"),
    ):
        assert source.count(needle) == 1
        source = source.replace(needle, replacement)
    namespace = dict(
        observe=observe,
        observed_product=observed_product,
        observed_divmod=observed_divmod,
    )
    exec(
        compile(inverse + "\n" + source, "<observed literal series division>", "exec"),
        namespace,
    )
    return namespace["_SeriesRing"], events


def reduction_budget(modulus, bits):
    return (
        1
        if modulus is None
        else 4 * (2 * (bits + modulus.bit_length() + 2) + 1) ** 2 + 10
    )


def euclid_budget(bits):
    return (2 * bits + 1) * (6 * (2 * bits + 1) ** 2 + 12) + 1


def division_budget(modulus, input_bits, divisor_bits):
    if modulus is None:
        return 3 * (2 * (input_bits + divisor_bits) + 1) ** 2 + 12
    mb = modulus.bit_length()
    raw = 6 * (2 * (divisor_bits + mb) + 1) ** 2 + 12 + euclid_budget(mb)
    entry = raw + 2 * (2 * (divisor_bits + mb + 2) + 1) ** 2 + 20
    return (
        entry
        + (2 * (mb + 1) + 1) ** 2
        + 4
        + reduction_budget(modulus, mb)
        + (2 * (input_bits + mb) + 1) ** 2
        + reduction_budget(modulus, input_bits + mb)
        + 9
    )


def model_divide(value, divisor, modulus, csharp):
    events, stats = [], Counter(divisions=1)

    def observe(kind, *values):
        events.append(dict(kind=kind, values=list(map(str, values))))

    if modulus is None:
        quotient = (
            abs(value) // divisor * (-1 if value < 0 else 1)
            if csharp
            else value // divisor
        )
        remainder = value - quotient * divisor
        observe("integer", value, divisor, quotient, remainder)
        answer = quotient if not remainder else None
        stats.update(integerDivisions=1, inexactRejections=int(bool(remainder)))
        price = 2 * charge(value, divisor) + charge(remainder, 0) + 12
        assert abs(quotient).bit_length() <= abs(value).bit_length()
        assert abs(remainder).bit_length() <= divisor.bit_length()
    else:
        if not csharp:
            observe("entry", divisor, modulus)
        old_r, r, old_s, s = (divisor if csharp else divisor % modulus), modulus, 1, 0
        core, rounds = 1, 0
        while r:
            q = old_r // r
            observe("euclid", old_r, r, old_s, s, q)
            core += (
                charge(old_r, r)
                + charge(q, r)
                + charge(old_r, q * r)
                + charge(q, s)
                + charge(old_s, q * s)
                + r.bit_length()
                + 13
            )
            old_r, r, old_s, s = r, old_r - q * r, s, old_s - q * s
            assert max(old_r, r, abs(old_s), abs(s)) <= modulus
            assert old_s * s <= 0 and abs(old_s) * r + abs(s) * old_r == modulus
            rounds += 1
        observe("terminal", old_r, r, old_s, s)
        mb, db = modulus.bit_length(), divisor.bit_length()
        assert rounds <= 2 * mb + 1 and old_r == gcd(divisor, modulus)
        assert abs(old_s) <= modulus and (old_s * divisor - old_r) % modulus == 0
        assert core <= (
            6 * (2 * (db + mb) + 1) ** 2 + 12 + euclid_budget(mb)
            if csharp
            else euclid_budget(mb)
        )
        price = (
            core + 4
            if csharp
            else charge(divisor, modulus) + core + charge(modulus, 1) + 6
        )
        price += charge(old_r, 1) + 4
        stats.update(
            modularDivisions=1, euclidRounds=rounds, nonunitRejections=int(old_r != 1)
        )
        if old_r != 1:
            answer = None
        else:
            factor = old_s if csharp else old_s % modulus
            observe("factor", value, factor, value * factor)
            stats["negativeFactors"] += int(factor < 0)
            stats["rawProductBits"] = abs(value * factor).bit_length()
            assert abs(factor).bit_length() <= mb
            assert abs(value * factor).bit_length() <= abs(value).bit_length() + mb
            coefficient_price = (
                0 if csharp else primitives.reduce_cost(old_s, modulus, False)[1]
            )
            answer, reduced_price = primitives.reduce_cost(
                value * factor, modulus, csharp
            )
            price += coefficient_price + charge(value, factor) + reduced_price + 7
            # Independent reference; never used by the literal implementation/model.
            assert answer == value * pow(divisor, -1, modulus) % modulus
        price += 2
    bound = division_budget(modulus, abs(value).bit_length(), divisor.bit_length())
    assert price <= bound
    stats.update(generatedWork=price, budgetAllowance=bound)
    return answer, events, price, stats


def cases():
    rows = []
    moduli = [None, 2, 4, 6, 17, 25, 101, 2**127 - 1, 2**256 + 297]
    for modulus in moduli:
        for divisor in [1, 2, 3, 5, 17, 31, 257, 2**31 - 1]:
            for value in [
                0,
                1,
                -1,
                divisor * 7,
                -divisor * 7,
                divisor * 7 + 1,
                -divisor * 7 - 1,
                2**513 + 123,
                -(2**513 + 123),
            ]:
                rows.append(
                    dict(
                        op="divide",
                        modulus=None if modulus is None else str(modulus),
                        value=str(value),
                        divisor=divisor,
                    )
                )
        for count in [0, 1, 2, 4, 8, 18, 33]:
            rows.append(
                dict(
                    op="validate",
                    modulus=None if modulus is None else str(modulus),
                    count=count,
                )
            )
    for modulus in [-(2**257), -1, 0, 1]:
        rows.append(dict(op="divide", modulus=str(modulus), value="0", divisor=1))
        rows.append(dict(op="validate", modulus=str(modulus), count=33))
    return rows


def main():
    pins = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}
    work = ROOT / "outputs/research/sea-series-division"
    work.mkdir(parents=True, exist_ok=True)
    project, config = harness(work)
    rows = cases()
    inputs, outputs = work / "cases.json", work / "replies.json"
    inputs.write_text(json.dumps(rows), encoding="utf8")
    command(
        "dotnet", "restore", project, "--configfile", config, "--verbosity", "quiet"
    )
    command("dotnet", "build", project, "--no-restore", "--verbosity", "quiet")
    command("dotnet", work / "bin/Debug/net10.0/SeriesMath.dll", inputs, outputs)
    native = json.loads(outputs.read_text(encoding="utf8"))
    cls, events = python_class()
    totals = {host: Counter() for host in ("python", "csharp")}
    replay = []
    for row, cs in zip(rows, native, strict=True):
        events.clear()
        modulus = None if row["modulus"] is None else int(row["modulus"])
        try:
            ring = cls(modulus)
            if row["op"] == "divide":
                answer = [ring.divide(int(row["value"]), row["divisor"])]
            else:
                answer = []
                for divisor in range(1, row["count"] + 1):
                    events.append(dict(kind="check", values=[str(divisor)]))
                    ring.divide(0, divisor)
            py = dict(status="ok", values=list(map(str, answer)), events=events.copy())
        except (ValueError, ArithmeticError):
            py = dict(status="rejected", values=[], events=events.copy())
        assert (py["status"], py["values"]) == (cs["status"], cs["values"])
        for host, reply in (("python", py), ("csharp", cs)):
            csharp = host == "csharp"
            guard_bits = 0 if modulus is None else abs(modulus).bit_length()
            guard_price = 1 if modulus is None else charge(modulus, 2) + 3
            guard_allowance = (2 * (guard_bits + 2) + 1) ** 2 + 3
            assert guard_price <= guard_allowance
            totals[host].update(
                contextGuardChecks=1,
                contextGuardWork=guard_price,
                contextGuardAllowance=guard_allowance,
            )
            if modulus is not None and modulus < 2:
                assert reply == dict(status="rejected", values=[], events=[])
                totals[host]["modulusGuardRejections"] += 1
                continue
            if row["op"] == "divide":
                answer, expected, _, counts = model_divide(
                    int(row["value"]), row["divisor"], modulus, csharp
                )
                assert reply == dict(
                    status="rejected" if answer is None else "ok",
                    values=[] if answer is None else [str(answer)],
                    events=expected,
                )
                raw_bits = counts.pop("rawProductBits", 0)
                totals[host]["maximumRawProductBits"] = max(
                    totals[host]["maximumRawProductBits"], raw_bits
                )
                totals[host].update(counts)
            else:
                expected, paid, checked, failed = [], 0, 0, None
                for divisor in range(1, row["count"] + 1):
                    expected.append(dict(kind="check", values=[str(divisor)]))
                    answer, trace, price, counts = model_divide(
                        0, divisor, modulus, csharp
                    )
                    expected += trace
                    paid += price + 4
                    checked += 1
                    counts.pop("rawProductBits", None)
                    totals[host].update(counts)
                    if answer is None:
                        failed = divisor
                        break
                if failed is None:
                    paid += 1
                allowance = (
                    row["count"]
                    * (division_budget(modulus, 0, row["count"].bit_length()) + 4)
                    + 1
                )
                assert paid <= allowance and checked <= row["count"]
                if failed is not None:
                    assert gcd(failed, modulus) > 1 and all(
                        gcd(d, modulus) == 1 for d in range(1, failed)
                    )
                assert reply == dict(
                    status="ok" if failed is None else "rejected",
                    values=[],
                    events=expected,
                )
                totals[host].update(
                    validationCalls=1,
                    validationChecks=checked,
                    validationRejections=int(failed is not None),
                    validationWork=paid,
                    validationAllowance=allowance,
                )
        replay.append([row, py, cs])
    assert totals["csharp"]["negativeFactors"] > 0
    assert pins == {
        name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES
    }
    report = dict(
        recordedAtUtc=datetime.now(UTC).isoformat(),
        passed=True,
        pureMathematicsOnly=True,
        callsPerHost=len(rows),
        totals=totals,
        sourceSha256=pins,
        replaySha256=sha256(
            json.dumps(replay, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest(),
        scope="Exact integer and manual modular coefficient division, actual signed Euclidean starts/states/temporaries, raw CSharp versus canonical Python factors, nonunit/inexact rejection, original-input complete budgets and eager first-failing denominator validation. Composite and prime moduli, signed 514-bit numerators, divisors up to source Int32.MaxValue, negative terminal coefficients and modulus rejection before arithmetic are covered. Library gcd/inverse serve only as independent references. Positive source divisors and bounded natural validation counts are the native domain. No protocol, compiler/ABI or probabilistic claim.",
    )
    destination = ROOT / "docs/benchmarks/sea-series-division-checks.json"
    previous = (
        json.loads(destination.read_text(encoding="utf8"))
        if destination.exists()
        else {}
    )
    if {k: v for k, v in previous.items() if k != "recordedAtUtc"} != {
        k: v for k, v in report.items() if k != "recordedAtUtc"
    }:
        destination.write_text(
            json.dumps(report, indent=2) + "\n", encoding="utf8", newline="\n"
        )
    print(f"PASS {len(rows)} coefficient division/validation calls per host; {totals}")


if __name__ == "__main__":
    entrypoint(main)
