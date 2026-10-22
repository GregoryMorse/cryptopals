"""Compare independent Python/C# executions of both Schoof controllers."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from hashlib import sha256
from threading import Lock
from time import monotonic

from _common import ROOT, build_csharp_harness, entrypoint

CSHARP = r"""using System.Diagnostics;
using System.Numerics;
using System.Text.Json;
using Cryptopals.Set8;
BigInteger p=BigInteger.Parse(args[1]),a=BigInteger.Parse(args[2]);
BigInteger b=BigInteger.Parse(args[3]);
Action<int,int> progress=(ell,value)=>Console.Error.WriteLine(
    $"  C# {args[0]}: ell={ell}, residue={value}");
var watch=Stopwatch.StartNew();
var counted=args[0]=="odd" ? Schoof.CountOdd(a,b,p,progress)
    : Schoof.Count(a,b,p,progress);
watch.Stop();
using var process=Process.GetCurrentProcess();
process.Refresh();
Console.WriteLine(JsonSerializer.Serialize(new {
    order=counted.Order.ToString(),trace=counted.Trace.ToString(),modulus=counted.Modulus.ToString(),
    residues=counted.Residues.Select(r=>new {ell=r.Prime,value=r.Residue}),
    seconds=watch.Elapsed.TotalSeconds,peakWorkingSetBytes=process.PeakWorkingSet64
}));
"""


def peak_working_set_bytes() -> int:
    """OS process high-water mark, including interpreter/runtime overhead."""
    if os.name != "nt":
        import resource

        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return int(peak if sys.platform == "darwin" else 1024 * peak)
    import ctypes
    from ctypes import wintypes

    class MemoryCounters(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("PageFaultCount", wintypes.DWORD),
            *(
                (name, ctypes.c_size_t)
                for name in (
                    "PeakWorkingSetSize",
                    "WorkingSetSize",
                    "QuotaPeakPagedPoolUsage",
                    "QuotaPagedPoolUsage",
                    "QuotaPeakNonPagedPoolUsage",
                    "QuotaNonPagedPoolUsage",
                    "PagefileUsage",
                    "PeakPagefileUsage",
                )
            ),
        ]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetCurrentProcess.argtypes = []
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    psapi = ctypes.WinDLL("psapi", use_last_error=True)
    psapi.GetProcessMemoryInfo.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(MemoryCounters),
        wintypes.DWORD,
    ]
    psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
    counters = MemoryCounters()
    counters.cb = ctypes.sizeof(counters)
    if not psapi.GetProcessMemoryInfo(
        kernel.GetCurrentProcess(), ctypes.byref(counters), counters.cb
    ):
        raise ctypes.WinError(ctypes.get_last_error())
    return counters.PeakWorkingSetSize


def python_worker(arguments: list[str]) -> None:
    label, p, a, b = arguments
    sys.path.insert(0, str(ROOT))
    from Python.Set8.schoof import count_points_schoof, count_points_schoof_odd

    function = count_points_schoof_odd if label == "odd" else count_points_schoof
    started = monotonic()
    counted = function(
        int(a),
        int(b),
        int(p),
        lambda ell, value: print(
            f"  Python {label}: ell={ell}, residue={value}", file=sys.stderr, flush=True
        ),
    )
    seconds = monotonic() - started
    print(
        json.dumps(
            {
                "order": str(counted.order),
                "trace": str(counted.trace),
                "modulus": str(counted.modulus),
                "residues": [
                    {"ell": ell, "value": value} for ell, value in counted.residues
                ],
                "seconds": seconds,
                "peakWorkingSetBytes": peak_working_set_bytes(),
            }
        )
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--published", action="store_true")
    parser.add_argument("--resume", action="store_true")
    parser.add_argument(
        "--worker", nargs=4, metavar=("ROUTE", "P", "A", "B"), help=argparse.SUPPRESS
    )
    args = parser.parse_args()
    if args.worker:
        if args.worker[0] not in ("default", "odd"):
            parser.error("worker route must be default or odd")
        python_worker(args.worker)
        return
    sys.path.insert(0, str(ROOT))
    from Python.Set8.Solution8_59 import published_order_certificates

    assembly, environment = build_csharp_harness("schoof-resource-count", CSHARP)
    source_names = (
        "scripts/check_schoof_host_routes.py",
        "scripts/_common.py",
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
        "measurement": (
            "One fresh process per route; peakWorkingSetBytes is the OS process "
            "high-water mark including interpreter/runtime overhead. seconds times "
            "the counter; processWallSeconds also includes process startup."
        ),
        "published": args.published,
        "sourceSha256": hashes,
        "testedAssemblySha256": assembly_hash,
        "passed": False,
        "cases": [
            {
                "field": str(p),
                "a": str(a),
                "b": str(b),
                "expectedOrder": str(expected),
                "python": {},
                "csharp": {},
            }
            for p, a, b, expected in cases
        ],
    }
    name = (
        "schoof-published-host-routes.json"
        if args.published
        else "schoof-host-routes.json"
    )

    report_lock = Lock()
    checkpoint = ROOT / "outputs/benchmarks" / name
    if args.resume:
        previous = json.loads(checkpoint.read_text(encoding="utf-8"))
        if (
            previous["sourceSha256"] != hashes
            or previous["testedAssemblySha256"] != assembly_hash
        ):
            raise RuntimeError("Cannot resume: source or measured assembly changed")
        expected = [
            {k: c[k] for k in ("field", "a", "b", "expectedOrder")}
            for c in report["cases"]
        ]
        observed = [
            {k: c[k] for k in ("field", "a", "b", "expectedOrder")}
            for c in previous["cases"]
        ]
        if observed != expected or previous.get("measurement") != report["measurement"]:
            raise RuntimeError("Cannot resume: cases or measurement scope changed")
        report["cases"] = previous["cases"]
        report["resumedFromUtc"] = previous["recordedAtUtc"]

    def save() -> None:
        folders = [ROOT / "outputs/benchmarks"]
        if report["passed"]:
            folders.append(ROOT / "docs/benchmarks")
        for folder in folders:
            folder.mkdir(parents=True, exist_ok=True)
            temporary = folder / (name + ".tmp")
            temporary.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
            temporary.replace(folder / name)

    save()

    def routes(language: str, entry: dict, p: int, a: int, b: int) -> dict:
        result = entry[language]
        for label in ("default", "odd"):
            if label in result:
                if result[label].get("peakWorkingSetBytes", 0) <= 0:
                    raise RuntimeError("Checkpoint route lacks measured memory")
                continue
            started = monotonic()
            print(f"{language} {label}: field={p}, a={a}, b={b}", flush=True)
            command = (
                [
                    sys.executable,
                    str(ROOT / "scripts/check_schoof_host_routes.py"),
                    "--worker",
                ]
                if language == "python"
                else ["dotnet", str(assembly)]
            )
            output = subprocess.run(
                [*command, label, str(p), str(a), str(b)],
                cwd=ROOT,
                stdout=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                env=environment,
                check=True,
            )
            measured = json.loads(output.stdout)
            measured["processWallSeconds"] = round(monotonic() - started, 3)
            if measured["peakWorkingSetBytes"] <= 0 or measured["seconds"] < 0:
                raise RuntimeError("Invalid resource measurement")
            with report_lock:
                result[label] = measured
                save()
        return result

    with ThreadPoolExecutor(max_workers=2) as pool:
        for entry, (p, a, b, expected) in zip(report["cases"], cases, strict=True):
            py_future = pool.submit(routes, "python", entry, p, a, b)
            cs_future = pool.submit(routes, "csharp", entry, p, a, b)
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
