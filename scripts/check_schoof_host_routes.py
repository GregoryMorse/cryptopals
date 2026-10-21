"""Compare independent Python/C# executions of both Schoof controllers."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from hashlib import sha256
from time import monotonic

from _common import ROOT, entrypoint


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--published", action="store_true")
    args = parser.parse_args()
    sys.path.insert(0, str(ROOT))
    from Python.Set8.schoof import count_points_schoof, count_points_schoof_odd
    from Python.Set8.Solution8_59 import published_order_certificates

    assembly = ROOT / "CSharp/bin/Debug/net10.0/Cryptopals.Education.dll"
    if not assembly.is_file():
        raise RuntimeError("Build CSharp/Cryptopals.Education.csproj first")
    source_names = (
        "Python/Set8/schoof.py",
        "Python/Set8/schoof_primes.py",
        "Python/Set8/division_polynomials.py",
        "Python/Set5/arithmetic.py",
        "Python/Set8/number_theory.py",
        "Python/Set8/elliptic_curve.py",
        "Python/Set8/order_certificate.py",
        "Python/Set8/Solution8_59.py",
        "CSharp/Set8/Schoof.cs",
        "CSharp/Set8/SchoofPrimes.cs",
        "CSharp/Set8/NumberTheory.cs",
        "CSharp/Set8/OrderCertificate.cs",
        "CSharp/Set5/Arithmetic.cs",
        "CSharp/Runner.cs",
    )
    hashes = {
        name: sha256((ROOT / name).read_bytes()).hexdigest() for name in source_names
    }
    assembly_hash = sha256(assembly.read_bytes()).hexdigest()
    if args.published:
        certificates = published_order_certificates()
        cases = [(item.field, item.a, item.b, item.order) for item in certificates]
    else:
        curves = ((5, 0, 1), (7, 1, 1), (11, 1, 1), (101, 2, 3), (1009, 2, 3))
        cases = [
            (
                p,
                a,
                b,
                1
                + sum(
                    (y * y - (x**3 + a * x + b)) % p == 0
                    for x in range(p)
                    for y in range(p)
                ),
            )
            for p, a, b in curves
        ]
    report = {
        "recordedAtUtc": datetime.now(UTC).isoformat(),
        "scope": (
            "Independent runtime executions; expected orders are used only to check "
            "returned results. Compiler verification and probability proofs "
            "are separate gates."
        ),
        "published": args.published,
        "sourceSha256": hashes,
        "testedAssemblySha256": assembly_hash,
        "passed": False,
        "cases": [],
    }
    name = (
        "schoof-published-host-routes.json"
        if args.published
        else "schoof-host-routes.json"
    )

    def save() -> None:
        for folder in (ROOT / "outputs/benchmarks", ROOT / "docs/benchmarks"):
            folder.mkdir(parents=True, exist_ok=True)
            (folder / name).write_text(
                json.dumps(report, indent=2) + "\n", encoding="utf-8"
            )

    save()

    def python_routes(p: int, a: int, b: int) -> dict:
        result = {}
        for label, function in (
            ("default", count_points_schoof),
            ("odd", count_points_schoof_odd),
        ):
            started = monotonic()
            print(f"Python {label}: field={p}, a={a}, b={b}", flush=True)
            counted = function(
                a,
                b,
                p,
                lambda ell, value, stage=label: print(
                    f"  Python {stage}: ell={ell}, residue={value}", flush=True
                ),
            )
            result[label] = {
                "order": str(counted.order),
                "trace": str(counted.trace),
                "modulus": str(counted.modulus),
                "residues": [
                    {"ell": ell, "value": value} for ell, value in counted.residues
                ],
                "seconds": round(monotonic() - started, 3),
            }
        return result

    def csharp_routes(p: int, a: int, b: int) -> dict:
        result = {}
        for label, operation in (
            ("default", "--schoof-count"),
            ("odd", "--schoof-odd"),
        ):
            started = monotonic()
            print(f"C# {label}: field={p}, a={a}, b={b}", flush=True)
            output = subprocess.run(
                ["dotnet", str(assembly), operation, str(p), str(a), str(b)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            if output.returncode:
                raise RuntimeError(output.stderr[-6000:])
            result[label] = json.loads(output.stdout)
            result[label]["seconds"] = round(monotonic() - started, 3)
        return result

    with ThreadPoolExecutor(max_workers=2) as pool:
        for p, a, b, expected in cases:
            py_future = pool.submit(python_routes, p, a, b)
            cs_future = pool.submit(csharp_routes, p, a, b)
            py, cs = py_future.result(), cs_future.result()
            for label in ("default", "odd"):
                assert py[label]["order"] == cs[label]["order"] == str(expected), (
                    p,
                    a,
                    b,
                    label,
                )
                for key in ("trace", "modulus", "residues"):
                    assert py[label][key] == cs[label][key], (p, a, b, label, key)
            assert py["default"]["trace"] == py["odd"]["trace"]
            report["cases"].append(
                {
                    "field": str(p),
                    "a": str(a),
                    "b": str(b),
                    "expectedOrder": str(expected),
                    "python": py,
                    "csharp": cs,
                }
            )
            save()
            print(f"PASS: four full executions for field={p}, b={b}", flush=True)
    assert sha256(assembly.read_bytes()).hexdigest() == assembly_hash, (
        "Assembly changed during verification"
    )
    assert all(
        sha256((ROOT / path).read_bytes()).hexdigest() == digest
        for path, digest in hashes.items()
    ), "Source changed during verification"
    report["passed"] = True
    save()
    print(
        f"PASS: {len(cases)} curves, default and exact odd-prime routes "
        "in both languages"
    )


if __name__ == "__main__":
    entrypoint(main)
