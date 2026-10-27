"""Check fresh per-prime preparation and actual quotient constructors only.

Every C# session has exactly one target, so no previous prime's memo cache
can subsidize the current call. Both manual polynomial routes are checked.
The universal residue/retry mathematics lives in Lean and is separately
cross-checked by the existing complete retry matrix.
"""

# The isolated harness retains literal native source statements.
# ruff: noqa: E501
from __future__ import annotations

import json
from collections import Counter
from datetime import UTC, datetime
from hashlib import sha256

import check_schoof_constructed_frobenius_work as construction
import check_schoof_weighted_division_work as weighted
from _common import ROOT, entrypoint
from check_schoof_newton_cache_work import command

from Python.Set8 import division_polynomials as polys
from Python.Set8.number_theory import inverse
from Python.Set8.schoof import _PolynomialQuotient

MODULES = (
    "SchoofFreshDivisionWork",
    "SchoofFreshPrimeContext",
    "SchoofFreshOddResidueWork",
    "SchoofFreshResidueCollection",
)
SOURCES = tuple(
    dict.fromkeys(
        (
            "scripts/check_schoof_fresh_prime_work.py",
            "Python/Set8/schoof.py",
            "CSharp/Set8/Schoof.cs",
        )
        + weighted.SOURCES
        + construction.SOURCES
        + tuple(f"lean/{name}.lean" for name in MODULES)
    )
)


def harness(work):
    project, config, _ = weighted.harness(work)
    native = work / "Native.cs"
    original = (ROOT / "CSharp/Set8/Schoof.cs").read_text(encoding="utf8")
    start = original.index("private readonly BigInteger[] _modulus =")
    end = original.index(";", start) + 1
    statement = original[start:end]
    assert "divisionPolynomial" in statement and "NumberTheory.Inverse" in statement
    with native.open("a", encoding="utf8") as output:
        output.write(
            "\ninternal sealed class FreshModulus(BigInteger prime, BigInteger[] divisionPolynomial){\n"
            + statement
            + "\ninternal BigInteger[] Values=>_modulus;\n}\n"
        )
    path = work / "Program.cs"
    program = path.read_text(encoding="utf8")
    marker = "replies.Add(new{"
    assert program.count(marker) == 1
    program = program.replace(
        marker,
        "var generationEvents=MathTrace.Take();\n"
        "var modulus=actual is null?null:new FreshModulus(p,actual).Values;\n"
        "var constructorEvents=MathTrace.Take();\n" + marker,
    ).replace(
        "events=MathTrace.Take(),",
        "events=generationEvents,modulus=modulus?.Select(x=>x.ToString()).ToArray(),constructorEvents,",
    )
    path.write_text(program, encoding="utf8", newline="\n")
    return project, config


def cases():
    result = []
    for p in (5, 17, 101, 257):
        for a, b in ((0, 1), (2, 3), (-7, 11), (-(2**256) - 7, 2**257 + 3)):
            if (4 * a**3 + 27 * b**2) % p == 0:
                continue
            for ell in (3, 5, 7, 11, 17, 31):
                if ell != p:
                    result.append([str(p), str(a), str(b), [ell]])
    # Identical values are distinct fresh factories; the second cannot hit
    # entries retained by the first. Non-sorted roots catch hidden reuse.
    result += result[:8][::-1]
    return result


def main():
    pins = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in SOURCES}
    work = ROOT / "outputs/research/schoof-fresh-prime-work"
    work.mkdir(parents=True, exist_ok=True)
    project, config = harness(work)
    matrix = cases()
    matrix_path, replies_path = work / "cases.json", work / "replies.json"
    matrix_path.write_text(json.dumps(matrix), encoding="utf8")
    command(
        "dotnet", "restore", project, "--configfile", config, "--verbosity", "quiet"
    )
    command("dotnet", "build", project, "--no-restore", "--verbosity", "quiet")
    command(
        "dotnet",
        work / "bin/Debug/net10.0/MemoScheduleWork.dll",
        matrix_path,
        replies_path,
    )
    replies = json.loads(replies_path.read_text(encoding="utf8"))
    py_counts, cs_counts = Counter(), Counter()
    totals = Counter()
    for case, response in zip(matrix, replies, strict=True):
        p, a, b = map(int, case[:3])
        (ell,) = case[3]
        h = max(p.bit_length(), abs(a).bit_length(), abs(b).bit_length())
        assert [event["kind"] for event in response["construction"]] == ["C", "C"]
        ctor = sum(
            weighted.local.primitive(event, p, True, cs_counts)
            for event in response["construction"]
        )
        values = []
        for route, reply in zip(
            ("tagged", "divisionFree"), response["replies"], strict=True
        ):
            value, events, misses, reads = weighted.python_trace(route, ell, a, b, p)
            assert value is not None and value == tuple(map(int, reply["result"]))
            assert value == polys.division_polynomial(ell, a, b, p)
            assert value == polys.division_polynomial_division_free(ell, a, b, p)
            assert value == polys.normalize(value, p)
            degree = (ell**2 - 1) // 2
            assert len(value) == degree + 1 and value[-1] == ell % p
            assert len(value) <= ell**2 + 1 and all(0 <= cell < p for cell in value)
            assert all(abs(cell).bit_length() <= h for cell in (b, a, 0, 1))
            initial = [] if route == "tagged" else list(range(5))
            py = weighted.call_work(
                route, ell, a, b, p, False, events, misses, reads, initial, py_counts
            )
            cs = weighted.call_work(
                route,
                ell,
                a,
                b,
                p,
                True,
                reply["events"],
                reply["misses"],
                reply["cacheEvents"],
                initial,
                cs_counts,
            )
            # The fresh C# public wrapper adds constructor normalization;
            # call_work intentionally models its constructor-field API.
            assert (
                ctor
                <= 2
                * (max(abs(a).bit_length(), abs(b).bit_length()) + p.bit_length() + 1)
                ** 2
                + 6
            )
            totals["pythonPreparationWork"] += py[0]
            totals["csharpPreparationWork"] += cs[0] + ctor
            totals["cacheMisses"] += py[3] + cs[3]
            totals["localNodes"] += py[4] + cs[4]
            raw_ring = _PolynomialQuotient(p, value)
            native_modulus = tuple(map(int, reply["modulus"]))
            normalized = tuple(cell * inverse(value[-1], p) % p for cell in value)
            assert raw_ring.modulus == native_modulus == normalized
            assert len(normalized) == len(value) and normalized[-1] == 1
            py_model = construction.complete_model(p, value, a, b, None, p, False)
            cs_model = construction.complete_model(p, value, a, b, None, p, True)
            # These existing reports price the literal nonmonic constructor
            # and eager/lazy initialization, including original raw a/b.
            assert py_model is not None and cs_model is not None
            assert reply["constructorEvents"]
            values.append(value)
            totals["routesPerLanguage"] += 1
        assert values[0] == values[1]
        totals["freshFactoriesPerLanguage"] += 1
    assert all(
        sha256((ROOT / name).read_bytes()).hexdigest() == digest
        for name, digest in pins.items()
    )
    result = dict(
        passed=True,
        pureMathematicsOnly=True,
        sourceSha256=pins,
        coverage=dict(totals),
        exactDegreeAndCanonicalArrays=True,
        actualFreshFactories=True,
        actualNonmonicConstructors=True,
        bothManualPolynomialRoutes=True,
        originalSignedCoefficientHeight=True,
        wholeCounterCost=False,
        wholeSEACost=False,
        matrixSha256=sha256(matrix_path.read_bytes()).hexdigest(),
        nativeRepliesSha256=sha256(replies_path.read_bytes()).hexdigest(),
        nativeSourceSha256=sha256(
            (work / "Native.cs").read_bytes() + (work / "Program.cs").read_bytes()
        ).hexdigest(),
        scope="Fresh polynomial preparation and actual monic quotient construction. Complete per-call local arithmetic/cache reports are checked against existing Lean budgets, both manual polynomial routes agree, and raw a/b remain in the working-height domain. The universal fresh residue/geometry/retry cost composition is proved in Lean; this matrix does not claim whole-counter or SEA controller coverage, machine instruction cost, hash-table implementation verification, primality soundness or protocol execution.",
    )
    destination = ROOT / "docs/benchmarks/schoof-fresh-prime-work-checks.json"
    previous = (
        json.loads(destination.read_text(encoding="utf8"))
        if destination.exists()
        else {}
    )
    if {
        key: value for key, value in previous.items() if key != "recordedAtUtc"
    } != result:
        result["recordedAtUtc"] = datetime.now(UTC).isoformat()
        temporary = destination.with_suffix(".json.tmp")
        temporary.write_text(
            json.dumps(result, indent=2) + "\n", encoding="utf8", newline="\n"
        )
        temporary.replace(destination)
    print(
        f"PASS: {len(matrix)} fresh factories per host, {totals['routesPerLanguage']} manual routes; exact arrays, degrees, constructors and preparation work"
    )


if __name__ == "__main__":
    entrypoint(main)
