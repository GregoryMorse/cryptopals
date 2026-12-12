"""Replay both point counters against kernel-checked edge cardinalities."""

import argparse
import json
import re
import subprocess
import sys
import tomllib
from dataclasses import asdict, dataclass
from hashlib import sha256
from math import prod
from pathlib import Path

from _common import ROOT, build_csharp_harness, entrypoint, modern_csharp_sources
from check_lean_components import inspect_receipt, require
from check_proof_coverage import ALLOWED_AXIOMS, without_comments

BENCH = ROOT / "docs/benchmarks"
PROOF = BENCH / "curve-edge-orders-proofs.json"
REPORT = BENCH / "curve-edge-orders-native.json"
LEAN_FILE = ROOT / "lean/CurveEdgeOrders.lean"
PREFIX = "Cryptopals.CurveEdgeOrders."
# A closed equation, no hypotheses or parameters. The RHS is used only
# when the counter returns. Neither host receives a point or its period.
STATEMENT = re.compile(
    r"^theorem (order_\w+) : order (\d+) (\d+) (\d+) = (\d+) := by$", re.M
)

HARNESS = r"""
using System.Numerics;
using System.Text.Json;
using Cryptopals.Set8;

var jobs = JsonSerializer.Deserialize<Job[]>(Console.In.ReadToEnd())!;
foreach (var job in jobs)
{
    BigInteger p = job.Field, a = job.A, b = job.B;
    if (job.Route == "sea")
    {
        var s = SeaPointCount.Count(a, b, p, job.Integer, job.Budget,
            verifyObservations: job.Certified, manualOrdering: job.Manual,
            manualTables: job.Manual);
        if (job.Certified && !SeaPointCount.VerifyCertifiedCount(s))
            throw new ArithmeticException("Invalid SEA certificate");
        Console.WriteLine(JsonSerializer.Serialize(new {
            field = (long)s.Field, a = (long)s.A, b = (long)s.B,
            order = (long)s.Order, trace = (long)s.Trace, modulus = (long)s.Modulus,
            observations = s.Observations.Select(o => new {
                ell = o.Ell, method = o.Method, candidates = o.Candidates,
                projective_order = o.ProjectiveOrder, diagnostic = o.Diagnostic
            }),
            ordinary_witness = s.OrdinaryWitness is null ? null :
                new[] { s.OrdinaryWitness.Value.Ell, s.OrdinaryWitness.Value.Residue },
            schoof_refinements = s.SchoofRefinements,
            schoof_cross_checks = s.SchoofCrossChecks,
            matching_work = s.MatchingWork, point_attempts = s.PointAttempts
        }));
        continue;
    }
    var r = job.Route switch {
        "default" => Schoof.Count(a, b, p, manual: job.Manual),
        "odd" => Schoof.CountOdd(a, b, p, manual: job.Manual),
        "elementary" => Schoof.CountElementary(a, b, p, manual: job.Manual),
        _ => throw new ArgumentOutOfRangeException(nameof(job.Route))
    };
    Console.WriteLine(JsonSerializer.Serialize(new {
        field = (long)r.Field, a = (long)r.A, b = (long)r.B,
        order = (long)r.Order, trace = (long)r.Trace, modulus = (long)r.Modulus,
        residues = r.Residues.Select(t => new[] { t.Prime, t.Residue })
    }));
}

record Job(int Field, int A, int B, string Route, bool Manual, bool Integer,
           bool Certified, int? Budget);
"""


def digest(value):
    return sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def source_digest(path):
    return sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def equations(source, names):
    matches = STATEMENT.findall(without_comments(source))
    counts = {
        (int(p), int(a), int(b)): (int(n), PREFIX + name)
        for name, p, a, b, n in matches
    }
    audited = {n for n in names if n.startswith(PREFIX + "order_")}
    require(
        len(matches) == len(counts) == len(audited) == 8
        and {name for _, name in counts.values()} == audited,
        "Expected eight distinct audited cardinality equations",
    )
    return counts


def certified_orders():
    config = tomllib.loads((ROOT / "lean/lakefile.toml").read_text(encoding="utf-8"))
    roots = set(config["defaultTargets"]) & {r["name"] for r in config["lean_lib"]}
    modules, names = inspect_receipt(PROOF, roots)
    proof = json.loads(PROOF.read_bytes())
    require(
        proof["passed"]
        and proof["exactNameAxiomAuditPassed"]
        and set(proof["allowedAxioms"]) == ALLOWED_AXIOMS
        and set(proof["axiomDependencies"]) == set(names)
        and all(
            set(used) <= ALLOWED_AXIOMS for used in proof["axiomDependencies"].values()
        )
        and list(proof["compilations"]) == modules
        and all(row["exitCode"] == 0 for row in proof["compilations"].values()),
        "Invalid order certificate receipt",
    )
    return equations(LEAN_FILE.read_text(encoding="utf-8"), names)


@dataclass(frozen=True)
class Job:
    field: int
    a: int
    b: int
    route: str
    manual: bool
    integer: bool = False
    certified: bool = False
    budget: int | None = None

    def request(self):
        return {key.capitalize(): value for key, value in asdict(self).items()}


def cases(curves):
    for curve in sorted(curves):
        for manual in (False, True):
            for route in ("default", "odd", "elementary"):
                yield Job(*curve, route, manual)
            for integer in (False, True):
                for checked in (False, True):
                    yield Job(*curve, "sea", manual, integer, checked)
                yield Job(*curve, "sea", manual, integer, False, 0)


def execute_python(job):
    from Python.Set8.schoof import (
        count_points_schoof,
        count_points_schoof_elementary,
        count_points_schoof_odd,
    )
    from Python.Set8.sea import count_points_sea, verify_certified_count

    args = (job.a, job.b, job.field)
    if job.route == "sea":
        result = count_points_sea(
            *args,
            integer_relation=job.integer,
            matching_budget=job.budget,
            verify_observations=job.certified,
            manual_ordering=job.manual,
            manual_group=job.manual,
            manual_tables=job.manual,
        )
        require(
            not job.certified or verify_certified_count(result),
            f"Invalid certificate {job}",
        )
    else:
        counter = {
            "default": count_points_schoof,
            "odd": count_points_schoof_odd,
            "elementary": count_points_schoof_elementary,
        }[job.route]
        result = counter(*args, manual=job.manual)
    return json.loads(json.dumps(asdict(result)))


def execute_csharp(jobs):
    assembly, env = build_csharp_harness("curve-edge-orders", HARNESS)
    data = subprocess.check_output(
        ["dotnet", str(assembly)],
        input=json.dumps([job.request() for job in jobs]),
        cwd=ROOT,
        env=env,
        text=True,
    )
    return [json.loads(row) for row in data.splitlines()]


def compare(job, expected, python, csharp):
    require(python == csharp, f"Native transcript mismatch {job}")
    require(
        (python["field"], python["a"], python["b"]) == (job.field, job.a, job.b)
        and python["order"] == expected
        and python["trace"] == job.field + 1 - expected,
        f"Native result differs from the Lean equation {job}",
    )
    if job.route == "sea":
        primes = [obs["ell"] for obs in python["observations"]]
        for obs in python["observations"]:
            require(
                python["trace"] % obs["ell"] in obs["candidates"],
                f"Missing true residue {job}",
            )
        if job.budget == 0 or job.certified:
            require(
                python["matching_work"] == python["point_attempts"] == 0,
                f"Unexpected point match {job}",
            )
        limit = job.field.bit_length() ** 2 if job.budget is None else job.budget
        tries = python["point_attempts"]
        require(
            0 <= tries <= min(job.field.bit_length(), job.field)
            and 0 <= python["matching_work"] <= 64 * tries * limit,
            f"Excessive matching charge {job}",
        )
    else:
        primes = [ell for ell, _ in python["residues"]]
        for ell, value in python["residues"]:
            require(python["trace"] % ell == value, f"Wrong residue {job}")
    require(
        primes
        and len(set(primes)) == len(primes)
        and prod(primes) == python["modulus"],
        f"Invalid modulus {job}",
    )
    return digest(python)


def pins():
    paths = [
        Path(__file__).resolve(),
        ROOT / "scripts/_common.py",
        ROOT / "Python/__init__.py",
        ROOT / "Python/entropy.py",
        ROOT / "Python/reliability.py",
        ROOT / "Python/Set5/__init__.py",
        ROOT / "Python/Set5/arithmetic.py",
        *modern_csharp_sources(),
    ]
    paths.extend(
        ROOT / ("Python/Set8/" + name + ".py")
        for name in (
            "__init__",
            "sea",
            "sea_atkin",
            "sea_buckets",
            "sea_candidates",
            "sea_ordering",
            "sea_refinement",
            "sea_proposal",
            "sea_regular",
            "sea_elkies",
            "eta_modular",
            "prime_field",
            "schoof",
            "schoof_primes",
            "division_polynomials",
            "elliptic_curve",
            "number_theory",
        )
    )
    return {p.relative_to(ROOT).as_posix(): source_digest(p) for p in sorted(paths)}


def run():
    sys.path.insert(0, str(ROOT))
    curves = certified_orders()
    jobs = list(cases(curves))
    before = pins()
    print(f"Running {len(jobs)} cases per host", flush=True)
    csharp = execute_csharp(jobs)
    print("C# counters completed", flush=True)
    hashes = []
    for job, actual in zip(jobs, csharp, strict=True):
        if job.route == "default":
            print(
                f"Checking {job.field}, {job.a}, {job.b}, manual={job.manual}",
                flush=True,
            )
        expected, _ = curves[job.field, job.a, job.b]
        hashes.append(compare(job, expected, execute_python(job), actual))
    for name, module in sys.modules.copy().items():
        if name == "Python" or name.startswith("Python."):
            file = Path(module.__file__).resolve().relative_to(ROOT).as_posix()
            require(file in before, f"Unpinned Python module {file}")
    require(before == pins() and curves == certified_orders(), "Changed during replay")
    return {
        "passed": True,
        "proofSha256Lf": source_digest(PROOF),
        "sourceSha256LF": before,
        "casesPerHost": len(jobs),
        "schoofPerHost": sum(j.route != "sea" for j in jobs),
        "seaPerHost": sum(j.route == "sea" for j in jobs),
        "certifiedSeaRechecksPerHost": sum(j.certified for j in jobs),
        "casesSha256": digest([j.request() for j in jobs]),
        "pairedTranscriptSha256": hashes,
        "limits": [
            "The inputs are the eight prime-field curves in the Lean equations.",
            "The complete host reports agree and the orders match Lean.",
            "The host checks do not prove language semantics or a population law.",
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["record", "verify"])
    args = parser.parse_args()
    evidence = run()
    if args.mode == "record":
        REPORT.write_text(
            json.dumps(evidence, indent=2) + "\n", encoding="utf-8", newline="\n"
        )
    else:
        require(json.loads(REPORT.read_bytes()) == evidence, "Changed edge replay")
    print(f"Passed {evidence['casesPerHost']} paired executions on eight curves")


if __name__ == "__main__":
    entrypoint(main)
