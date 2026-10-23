"""Replay the saved RC4 experiment and rejection controls through both hosts.

No fresh key collection is needed. The current manual and reference scorers
must agree, then the actual qualified runners must make the same release.
Synthetic controls test rejection and ties, not the population hypothesis.
"""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import UTC, datetime
from hashlib import sha256

from _common import ROOT, build_csharp_harness, entrypoint, modern_csharp_sources

sys.path.insert(0, str(ROOT))

from cache_rc4_qualified import CACHE, FILES, verify  # noqa: E402
from check_rc4_l2_proofs import lean_reference_row  # noqa: E402

from Python.Set7.reference_run_56 import run  # noqa: E402
from Python.Set7.Solution7_56 import (  # noqa: E402
    COOKIE,
    reference_counts,
    reference_integer_likelihood_margin,
    reference_integer_likelihood_margin_manual,
)

HARNESS = r"""using System.Text.Json;
using Cryptopals.Set7;
if (args[0] == "replay")
    return ReferenceRun56.Run([args[1], "1", "--calibration-result", args[2]]);
using var payload = JsonDocument.Parse(File.ReadAllText(args[1]));
var reference = Solution7_56.ReferenceCounts();
foreach (var item in payload.RootElement.EnumerateArray()) {
    long[] row = item.GetProperty("counts").EnumerateArray()
        .Select(x => x.GetInt64()).ToArray();
    long[] weights = item.GetProperty("position").GetInt32() == 0
        ? reference.Z16 : reference.Z32;
    var actual = Solution7_56.ReferenceIntegerLikelihoodMarginManual(row, weights);
    var efficient = Solution7_56.ReferenceIntegerLikelihoodMargin(row, weights);
    if (actual != efficient)
        throw new ArithmeticException("RC4 scorer routes disagree.");
    Console.WriteLine(JsonSerializer.Serialize(new {
        candidate = actual.Candidate, margin = actual.Margin.ToString()
    }));
}
return 0;
"""


def main() -> None:
    cache = verify()
    lean_counts = (ROOT / "lean/RC4ReferenceCounts.lean").read_text(encoding="utf-8")
    if (
        tuple(lean_reference_row(lean_counts, name) for name in ("z16", "z32"))
        != reference_counts()
    ):
        raise RuntimeError("Lean reference counts differ from the host table")
    original = json.loads((CACHE / FILES[2]).read_bytes())
    sources = [
        "scripts/check_rc4_host_routes.py",
        "scripts/cache_rc4_qualified.py",
        "scripts/check_rc4_l2_proofs.py",
        "lean/RC4ReferenceCounts.lean",
        "Python/Set7/Solution7_56.py",
        "Python/Set7/reference_run_56.py",
        "Python/Set7/rc4_qualification.py",
        "Python/Set7/rc4_moments.py",
        "data/rc4_reference_z16_z32.tsv",
        *(
            str(path.relative_to(ROOT)).replace("\\", "/")
            for path in modern_csharp_sources()
        ),
    ]
    pins = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in sources}
    assembly, environment = build_csharp_harness("rc4-host56-parity", HARNESS)
    data = assembly.parent / "data"
    data.mkdir(exist_ok=True)
    (data / "rc4_reference_z16_z32.tsv").write_bytes(
        (ROOT / "data/rc4_reference_z16_z32.tsv").read_bytes()
    )
    work = ROOT / "outputs/research/rc4-host56-parity"
    cases = [
        {"position": position, "counts": row}
        for position, name in enumerate(("Z16", "Z32"))
        for row in original[name]
    ]
    for position, reference in enumerate(reference_counts()):
        for shift in (0, 1, 128, 255):
            cases.append(
                {
                    "position": position,
                    "counts": [reference[value ^ shift] for value in range(256)],
                }
            )
        for count in (0, 1, 1 << 22):
            cases.append({"position": position, "counts": [count] * 256})
    payload = work / "cases.json"
    payload.write_text(json.dumps(cases), encoding="utf-8")
    output = subprocess.run(
        ["dotnet", str(assembly), "score", str(payload)],
        cwd=ROOT,
        env=environment,
        capture_output=True,
        text=True,
        check=True,
    )
    actual = [json.loads(line) for line in output.stdout.splitlines() if line.strip()]
    for case, result in zip(cases, actual, strict=True):
        row = tuple(case["counts"])
        reference = reference_counts()[case["position"]]
        manual = reference_integer_likelihood_margin_manual(row, reference)
        assert manual == reference_integer_likelihood_margin(row, reference)
        assert manual == (result["candidate"], int(result["margin"]))
    replays = []
    for label, state in (
        ("observed", original),
        (
            "flat-rejection-control",
            {
                **original,
                "SamplesPerAlignment": 1 << 30,
                "Completed": [1 << 30] * 16,
                "Z16": [[1 << 22] * 256 for _ in range(16)],
                "Z32": [[1 << 22] * 256 for _ in range(14)],
            },
        ),
    ):
        samples = state["SamplesPerAlignment"]
        stem = f"reference-qualified-{samples}-{cache['files'][FILES[1]]}"
        results = []
        for language in ("python", "csharp"):
            folder = work / label / language
            destination = folder / "outputs/7.56"
            destination.mkdir(parents=True, exist_ok=True)
            checkpoint = destination / f"{stem}.json"
            checkpoint.write_text(json.dumps(state), encoding="ascii")
            before = sha256(checkpoint.read_bytes()).hexdigest()
            if language == "python":
                result = run(
                    samples,
                    1,
                    output_dir=destination,
                    calibration_result=CACHE / FILES[1],
                )
            else:
                completed = subprocess.run(
                    [
                        "dotnet",
                        str(assembly),
                        "replay",
                        str(samples),
                        str(CACHE / FILES[1]),
                    ],
                    cwd=folder,
                    env=environment,
                    capture_output=True,
                    text=True,
                    check=True,
                )
                result = json.loads(completed.stdout.splitlines()[-1])
            assert sha256(checkpoint.read_bytes()).hexdigest() == before
            for field in (
                "status",
                "candidateHex",
                "margins",
                "hostMarginThreshold",
                "hostMarginCertificatePresent",
                "qualifiedCalibration",
                "releasedCandidateHex",
                "conditionalTotalFailureBound",
            ):
                if results:
                    assert result[field] == results[0][field], (label, field)
            results.append(result)
        if label == "observed":
            assert results[0]["releasedCandidateHex"] == COOKIE.hex()
        else:
            assert results[0]["status"] == "no-margin-certificate"
            assert results[0]["releasedCandidateHex"] is None
            assert results[0]["margins"] == ["0"] * 30
        replays.append(
            {
                "case": label,
                "languages": ["python", "csharp"],
                "newQueries": 0,
                "status": results[0]["status"],
                "releasedCandidateHex": results[0]["releasedCandidateHex"],
            }
        )
    assert pins == {
        name: sha256((ROOT / name).read_bytes()).hexdigest() for name in sources
    }
    record = {
        "recordedAtUtc": datetime.now(UTC).isoformat(),
        "passed": True,
        "scope": (
            "Manual/reference score parity and actual cached host "
            "release/rejection; no new sampling"
        ),
        "pairedScoreCases": len(cases),
        "leanReferenceBinsChecked": 512,
        "replays": replays,
        "sourceSha256": pins,
        "testedHarnessSha256": sha256(assembly.read_bytes()).hexdigest(),
        "cacheFilesSha256": cache["files"],
        "populationHypothesisProved": False,
        "conditionalTotalFailureBound": cache["conditionalTotalFailureBound"],
    }
    for folder in (ROOT / "docs/benchmarks", ROOT / "outputs/benchmarks"):
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "rc4-host56-routes.json").write_text(
            json.dumps(record, indent=2) + "\n",
            encoding="utf-8",
        )
    print(f"PASS {len(cases)} paired scorers and four zero-query host replays")


if __name__ == "__main__":
    entrypoint(main)
